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
    @State private var l10n = ClavigerLocalizationStore.shared

    var body: some Scene {
        WindowGroup {
            let _ = l10n.revision
            MobileVault(model: session)
                .environment(\.locale, l10n.effectiveLocale)
                .environment(\.layoutDirection, l10n.effectiveLayoutDirection)
                #if CLAVIGER_FIXTURE_BUILD
                .preferredColorScheme(session.fixtureColorScheme)
                #endif
                .onOpenURL { url in
                    session.handleIncomingURL(url)
                }
                #if CLAVIGER_FIXTURE_BUILD
                .task { await SimulatorSDKProbe.runIfRequested() }
                #endif
        }
    }
}

private var localizedAutoFillManualGuidance: String {
    if #available(iOS 18.0, *) {
        return L10n("settings.autofill.guidance_ios18")
    }
    return L10n("settings.autofill.guidance_ios17")
}

private var localizedAutoFillSettingsFooter: String {
    if #available(iOS 18.0, *) {
        return L10n("settings.autofill.footer_ios18")
    }
    return L10n("settings.autofill.footer_ios17")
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
    var pendingOTPAuthPayload: OTPAuthPayload?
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
    private var autoFillRefreshGeneration: UInt64 = 0
    private let credentialIndexer = CredentialIdentityIndexer()
    private var generation = 0
    private var sessionAuthRevision: UInt64 = 0
    private var started = false
    private var deletingVaultFileInProgress = false
    private var deletingCurrentVaultInProgress = false
    private var lockingInProgress = false
    private var lockGeneration: UInt64 = 0
    private var pendingActiveRestoreLockGeneration: UInt64?
    #if CLAVIGER_FIXTURE_BUILD
    private(set) var fixtureRouteActive = false
    private(set) var fixtureActiveRoute: FaberRoute.RouteID?
    private(set) var fixtureColorScheme: ColorScheme?
    private(set) var fixtureTargetItem: ItemSummary?
    private(set) var fixtureEmptyRequested = false
    private(set) var fixtureEmptyGenerator = false
    private(set) var fixtureSyncConflictEmpty = false
    private(set) var fixtureQRScannerOpen = false
    var fixtureSyncConflictOpen = false
    var fixtureAutoFillOpen = false
    var fixtureAutoFillLocked = false
    var fixtureAutoFillEmpty = false
    private(set) var fixtureRouteRequest = UUID()
    private var fixtureDetailsByID = [UUID: ItemDetail]()
    private let fixtureCodeLease = UUID(uuidString: "11111111-1111-4111-8111-111111119999")!
    #endif

    var isFixtureEmptyGenerator: Bool {
        #if CLAVIGER_FIXTURE_BUILD
        return fixtureEmptyGenerator
        #else
        return false
        #endif
    }

    var fixtureNavigationToken: UUID? {
        #if CLAVIGER_FIXTURE_BUILD
        return fixtureRouteRequest
        #else
        return nil
        #endif
    }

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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return FaberRoute.SyntheticVault.search(items: vault?.items ?? [], query: request.query)
        }
        #endif
        return core.omniSearch(request)
    }

    func recordSearchUse(itemID: UUID, query: String = "") {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return }
        #endif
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

    var fixtureSheetColorScheme: ColorScheme? {
        #if CLAVIGER_FIXTURE_BUILD
        return fixtureColorScheme
        #else
        return nil
        #endif
    }

    func presentAlert(_ message: String?) {
        alert = message
    }

    func copyToClipboard(_ value: String, label: String) {
        MobileClipboardLease.shared.copy(value, clearAfter: clipboardClearSeconds)
        toastTrigger += 1
        let message = clipboardClearSeconds > 0
            ? L10n("vault.toast.copied_subject_clears_fmt", label, clipboardClearSeconds)
            : L10n("vault.toast.copied_subject_fmt", label)
        toastMessage = message
        toastTask?.cancel()
        toastTask = Task {
            do { try await Task.sleep(for: .seconds(MobileMetrics.Clipboard.toastDurationSeconds)) }
            catch { return }
            if toastMessage == message { toastMessage = nil }
        }
    }

    func refreshAutoFillStatus() async {
        autoFillRefreshGeneration &+= 1
        let requestGeneration = autoFillRefreshGeneration
        let isEnabled = await AutoFillSettingsCoordinator.refreshStatus(using: SystemCredentialIdentityStoreClient())
        guard requestGeneration == autoFillRefreshGeneration else { return }
        let wasEnabled = autofillEnabled
        autofillEnabled = isEnabled
        if isEnabled, wasEnabled == false, let vault {
            scheduleCredentialIndexing(for: vault)
        }
    }

    func openSystemAutoFillSettings() async -> AutoFillSettingsOpenOutcome {
        let outcome = await AutoFillSettingsCoordinator.openAutoFillSettings(
            using: SystemAutoFillSettingsOpener(),
            fallbackURLString: UIApplication.openSettingsURLString
        )
        await refreshAutoFillStatus()
        return outcome
    }

    private static func migrateLegacyStateIfNeeded(from legacy: URL, to shared: URL) {
        VaultStorage.migrateLegacyState(from: legacy, to: shared)
    }

    func restore(force: Bool = false) async {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            pending = false
            return
        }
        #endif
        guard force || !started else { return }
        guard vault == nil else { return }
        if force {
            guard !pending else { return }
            pending = true
        }
        started = true
        sessionAuthRevision &+= 1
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
        sessionAuthRevision &+= 1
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
        sessionAuthRevision &+= 1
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
        sessionAuthRevision &+= 1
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return }
        #endif
        guard !pending, vault != nil else { return }
        pending = true
        alert = nil
        let version = generation
        let authEpoch = sessionAuthRevision
        defer { if version == generation { pending = false } }
        do {
            let view = try await core.sync()
            guard version == generation else { return }
            vault = view
            scheduleCredentialIndexing(for: view)
        } catch {
            let pilot = error as? PilotError
            let isTerminalAuth = pilot == .reauthenticate || pilot == .unsupportedPolicy
            if version == generation {
                if isTerminalAuth {
                    await cleanupAfterForcedSignOut(
                        expectedGeneration: version,
                        authEpoch: authEpoch,
                        performLogOut: true,
                        failureAlert: error.localizedDescription
                    )
                } else if let cached = try? await core.presentation() {
                    guard version == generation else { return }
                    vault = cached
                    scheduleCredentialIndexing(for: cached)
                    alert = error.localizedDescription
                } else if await core.offlineAccount() == nil {
                    await cleanupAfterForcedSignOut(
                        expectedGeneration: version,
                        authEpoch: authEpoch,
                        performLogOut: false,
                        failureAlert: error.localizedDescription
                    )
                } else {
                    guard version == generation else { return }
                    lock()
                    alert = error.localizedDescription
                }
            } else if authEpoch == sessionAuthRevision {
                let hasNoAccount = await core.offlineAccount() == nil
                let livePresentation = try? await core.presentation()
                if authEpoch == sessionAuthRevision, isTerminalAuth || (hasNoAccount && livePresentation == nil) {
                    await cleanupAfterForcedSignOut(
                        expectedGeneration: version,
                        authEpoch: authEpoch,
                        performLogOut: isTerminalAuth,
                        failureAlert: isTerminalAuth ? error.localizedDescription : nil
                    )
                }
            }
        }
    }

    func detail(for id: UUID) async -> ItemDetail? {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return fixtureDetailsByID[id]
        }
        #endif
        guard vault != nil else { return nil }
        let version = generation
        let detail = try? await core.detail(for: id)
        return version == generation && vault != nil ? detail : nil
    }

    func healthReport() async throws -> VaultHealthReport {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return FaberRoute.SyntheticVault.healthReport(empty: fixtureEmptyRequested)
        }
        #endif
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            guard let detail = fixtureDetailsByID[item.id],
                  let value = detail.fields.first(where: { $0.id == field })?.value else {
                throw PilotError.unavailable
            }
            return value
        }
        #endif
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            guard let detail = fixtureDetailsByID[item.id],
                  let value = detail.fields.first(where: { $0.id == field })?.value else {
                throw PilotError.unavailable
            }
            copyToClipboard(value, label: label)
            return
        }
        #endif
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            copyToClipboard(FaberRoute.SyntheticVault.totpCode.code, label: L10n("item.field.otp"))
            return
        }
        #endif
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
        copyToClipboard(value, label: L10n("item.field.otp"))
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
        guard vault != nil else { return .unavailable }
        let version = generation
        let state = await core.attachmentWriteState(item: item)
        return version == generation && vault != nil ? state : .unavailable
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
        guard requestedAt == generation, !pending, vault != nil else { throw PilotError.locked }
        pending = true
        defer { if requestedAt == generation { pending = false } }
        try await core.discardAttachmentRecovery()
        guard requestedAt == generation, !Task.isCancelled, vault != nil else { throw PilotError.locked }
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
        return true
    }

    #if CLAVIGER_FIXTURE_BUILD
    func applyFixtureRoute(_ parsed: FaberRoute.ParsedRoute) {
        generation += 1
        started = true
        fixtureRouteActive = true
        fixtureActiveRoute = parsed.route
        fixtureColorScheme = parsed.prefersDarkScheme.map { $0 ? .dark : .light }
        fixtureSyncConflictOpen = false
        fixtureSyncConflictEmpty = false
        fixtureEmptyGenerator = false
        fixtureQRScannerOpen = false
        fixtureAutoFillOpen = false
        fixtureAutoFillLocked = false
        fixtureAutoFillEmpty = false
        fixtureTargetItem = nil
        pending = false
        alert = nil
        requiresTwoFactor = false
        biometricCanEnroll = false
        biometricEnrolled = false
        pinEnrolled = false
        isLocalVault = false
        account = FaberRoute.SyntheticVault.account
        let isEmpty = parsed.fixture == .empty
        fixtureEmptyRequested = isEmpty
        let presentation = FaberRoute.SyntheticVault.presentation(empty: isEmpty)
        fixtureDetailsByID = isEmpty ? [:] : FaberRoute.SyntheticVault.detailsByID

        switch parsed.route {
        case .locked:
            vault = nil
        case .vault, .settings, .health, .itemCreate, .importWizard,
             .touchIDSetup, .attachmentProof, .confirm, .security:
            vault = presentation
        case .generator:
            vault = presentation
            fixtureEmptyGenerator = isEmpty
        case .qrscanner:
            vault = presentation
            fixtureQRScannerOpen = true
        case .itemEdit, .largeType, .verification, .bulkMove, .itemLifecycle:
            vault = presentation
            if !isEmpty {
                let target = FaberRoute.SyntheticVault.resolveDetail(itemID: parsed.itemID)
                fixtureDetailsByID[target.summary.id] = target
                fixtureTargetItem = target.summary
            }
        case .itemDetail:
            vault = presentation
            if !isEmpty {
                let target = FaberRoute.SyntheticVault.resolveDetail(itemID: parsed.itemID)
                fixtureDetailsByID[target.summary.id] = target
                fixtureTargetItem = target.summary
            }
        case .syncConflict:
            vault = presentation
            fixtureSyncConflictEmpty = isEmpty
            fixtureSyncConflictOpen = true
        case .autofill:
            let locked = parsed.fixture == .locked
            fixtureAutoFillLocked = locked
            fixtureAutoFillEmpty = isEmpty
            vault = locked ? nil : presentation
            fixtureAutoFillOpen = true
        }
        fixtureRouteRequest = UUID()
    }

    func completeFixtureUnlock() {
        guard fixtureRouteActive else { return }
        applyFixtureRoute(.init(route: .vault, fixture: .populated))
    }

    func resolveFixtureSyncConflictKeepLocal() {
        guard fixtureRouteActive else { return }
        fixtureSyncConflictOpen = false
        fixtureActiveRoute = .vault
        fixtureRouteRequest = UUID()
    }
    #endif

    #if CLAVIGER_WRITE_BUILD
    func verifySavedDraft(name: String, notes: String, details: NewItemDetails?, totp: String?) async -> UUID? {
        let trimmedTOTP = totp?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let draftFields = trimmedTOTP.isEmpty ? [] : ["totp", trimmedTOTP]
        if let matched = try? await core.confirmSavedDraft(
            name: name,
            notes: notes,
            details: details,
            additionalDraftFields: draftFields
        ) {
            if vault?.items.contains(where: { $0.id == matched }) == true {
                return matched
            }
            alert = L10n("vault.error.item_save_failed")
            return nil
        }
        alert = L10n("vault.error.create_unconfirmed")
        return nil
    }

    func createItemOutcome(
        name: String,
        notes: String,
        details: NewItemDetails?,
        totp: String? = nil,
        existingCreatedID: UUID? = nil,
        needsSyncRefresh: Bool = false
    ) async -> MobileItemCreationOutcome {
        guard !pending else { return .failed }
        if existingCreatedID == nil {
            guard vault?.itemCreation == .available else { return .failed }
        }
        let existingIDs = Set((vault?.items ?? []).map(\.id))
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        return await MobileCreateExecutor.execute(
            client: core,
            name: name,
            notes: notes,
            details: details,
            totp: totp,
            existingCreatedID: existingCreatedID,
            needsSyncRefresh: needsSyncRefresh,
            existingItemIDs: existingIDs,
            isStillValid: { self.generation == version },
            onPresentation: { view in
                self.vault = view
                self.scheduleCredentialIndexing(for: view)
            },
            onLock: { self.lock() },
            onError: { message in self.alert = message },
            unconfirmedMessage: L10n("vault.error.create_unconfirmed"),
            saveFailedMessage: L10n("vault.error.item_save_failed")
        )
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return FaberRoute.SyntheticVault.editDraft(itemID: item, empty: fixtureEmptyRequested)
        }
        #endif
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

    private func runPresentationRefreshMutation(_ mutation: () async throws -> VaultPresentation) async throws {
        guard !pending, vault?.stale == false else { throw PilotError.unavailable }
        pending = true
        let version = generation
        let authEpoch = sessionAuthRevision
        defer { if version == generation { pending = false } }
        do {
            let updated = try await mutation()
            guard version == generation, !Task.isCancelled else { throw PilotError.locked }
            vault = updated
            scheduleCredentialIndexing(for: updated)
        } catch {
            let pilot = error as? PilotError
            let isTerminalAuth = pilot == .reauthenticate || pilot == .unsupportedPolicy
            if version == generation, !Task.isCancelled {
                if isTerminalAuth {
                    await cleanupAfterForcedSignOut(
                        expectedGeneration: version,
                        authEpoch: authEpoch,
                        performLogOut: true,
                        failureAlert: error.localizedDescription
                    )
                } else if let latest = try? await core.presentation() {
                    guard version == generation, !Task.isCancelled else { throw error }
                    vault = latest
                    scheduleCredentialIndexing(for: latest)
                } else if await core.offlineAccount() == nil {
                    await cleanupAfterForcedSignOut(
                        expectedGeneration: version,
                        authEpoch: authEpoch,
                        performLogOut: false,
                        failureAlert: error.localizedDescription
                    )
                } else {
                    guard version == generation, !Task.isCancelled else { throw error }
                    lock()
                }
            } else if authEpoch == sessionAuthRevision {
                let hasNoAccount = await core.offlineAccount() == nil
                let livePresentation = try? await core.presentation()
                if authEpoch == sessionAuthRevision, isTerminalAuth || (hasNoAccount && livePresentation == nil) {
                    await cleanupAfterForcedSignOut(
                        expectedGeneration: version,
                        authEpoch: authEpoch,
                        performLogOut: isTerminalAuth,
                        failureAlert: isTerminalAuth ? error.localizedDescription : nil
                    )
                }
            }
            throw error
        }
    }

    func changeLifecycle(_ item: UUID, action: ItemLifecycleAction, password: String) async throws {
        try await runPresentationRefreshMutation {
            try await core.changeItemLifecycle(item, action: action, password: password)
        }
    }

    func permanentDelete(_ item: UUID) async throws {
        try await runPresentationRefreshMutation {
            try await core.permanentDelete(item)
        }
    }

    func emptyTrash() async throws {
        let trashedIDs = (vault?.inactive ?? []).filter { $0.state == .trash }.map(\.id)
        guard !trashedIDs.isEmpty else { throw PilotError.unavailable }
        try await runPresentationRefreshMutation {
            try await core.emptyTrash(trashedIDs)
        }
    }

    func createFolder(name: String) async throws {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pending, vault?.stale == false, !trimmed.isEmpty else { throw PilotError.unavailable }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        let updated = try await core.createFolder(name: trimmed)
        guard version == generation, !Task.isCancelled else { throw PilotError.locked }
        vault = updated
        scheduleCredentialIndexing(for: updated)
    }

    func renameFolder(_ id: UUID, name: String) async throws {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pending, vault?.stale == false, !trimmed.isEmpty else { throw PilotError.unavailable }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        let updated = try await core.renameFolder(id, name: trimmed)
        guard version == generation, !Task.isCancelled else { throw PilotError.locked }
        vault = updated
        scheduleCredentialIndexing(for: updated)
    }

    func deleteFolder(_ id: UUID) async throws {
        guard !pending, vault?.stale == false else { throw PilotError.unavailable }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        let updated = try await core.deleteFolder(id)
        guard version == generation, !Task.isCancelled else { throw PilotError.locked }
        vault = updated
        scheduleCredentialIndexing(for: updated)
    }

    func bulkMoveFolder(_ ids: [UUID], to folderID: UUID?, passwordProof: String? = nil) async throws -> BulkMoveResult {
        guard !pending, vault?.stale == false else { throw PilotError.unavailable }
        pending = true
        alert = nil
        let version = generation
        let authEpoch = sessionAuthRevision
        defer { if version == generation { pending = false } }
        do {
            let outcome = try await core.bulkMoveFolder(ids, to: folderID, passwordProof: passwordProof)
            guard version == generation, !Task.isCancelled else { throw PilotError.locked }
            vault = outcome.presentation
            scheduleCredentialIndexing(for: outcome.presentation)
            let message = BulkMoveFeedback.message(for: outcome.result)
            if outcome.needsSync {
                alert = outcome.result.movedCount > 0
                    ? PilotError.editSavedNeedsSync.localizedDescription
                    : "Sync required to refresh the vault."
            } else {
                alert = message
            }
            return outcome.result
        } catch {
            let pilot = error as? PilotError
            if pilot == .reauthenticate || pilot == .unsupportedPolicy {
                await cleanupAfterForcedSignOut(
                    expectedGeneration: version,
                    authEpoch: authEpoch,
                    performLogOut: true,
                    failureAlert: error.localizedDescription
                )
            }
            throw error
        }
    }
    #endif

    func showCode(for item: ItemSummary, proof: String? = nil) async throws -> (code: ItemCode, lease: UUID)? {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return (FaberRoute.SyntheticVault.totpCode, fixtureCodeLease)
        }
        #endif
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return lease == fixtureCodeLease ? FaberRoute.SyntheticVault.totpCode : nil
        }
        #endif
        let version = generation
        let result = try? await core.currentCode(lease: lease)
        return version == generation && vault != nil ? result : nil
    }

    func hideCode(lease: UUID) async {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return }
        #endif
        await core.hideCode(lease: lease)
    }

    var localVaultDocumentsDirectory: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    func listLocalVaultFiles() async -> [LocalVaultFileEntry] {
        let docs = localVaultDocumentsDirectory
        return await Task.detached(priority: .utility) {
            LocalVaultFileNaming.listLocalVaultFiles(in: docs)
        }.value
    }

    private func currentLocalVaultCandidateURL(for targetAccount: LockedVault?) async -> URL? {
        guard isLocalVault, targetAccount != nil else { return nil }
        if let resolved = await core.localVaultURL() {
            return resolved
        }
        if let server = targetAccount?.server, server.hasPrefix("local://") {
            return URL(fileURLWithPath: String(server.dropFirst("local://".count)))
        }
        return nil
    }

    func managedLocalVaultEntry(for targetAccount: LockedVault?) async -> LocalVaultFileEntry? {
        guard let candidateURL = await currentLocalVaultCandidateURL(for: targetAccount) else { return nil }
        let docs = localVaultDocumentsDirectory
        return await Task.detached(priority: .utility) {
            LocalVaultFileNaming.managedLocalVaultEntry(at: candidateURL, in: docs)
        }.value
    }

    func deleteLocalVaultFile(_ entry: LocalVaultFileEntry) async throws {
        guard !pending else { throw LocalVaultFileNamingError.operationInProgress }
        pending = true
        deletingVaultFileInProgress = true
        let version = generation

        let docs = localVaultDocumentsDirectory
        let targetCanonicalPath = entry.url.standardizedFileURL.resolvingSymlinksInPath().path
        let currentCandidate = await currentLocalVaultCandidateURL(for: account)
        let deletingCurrentVault = currentCandidate?.standardizedFileURL.resolvingSymlinksInPath().path == targetCanonicalPath
        if deletingCurrentVault {
            sessionAuthRevision &+= 1
            deletingCurrentVaultInProgress = true
        }
        defer {
            deletingVaultFileInProgress = false
            deletingCurrentVaultInProgress = false
            if !lockingInProgress {
                pending = false
            }
        }

        // Acquire exclusive lock and verify file identity before mutating core session state.
        let lockedDeletion: LocalVaultFileNaming.LockedDeletion
        do {
            lockedDeletion = try await Task.detached(priority: .userInitiated) {
                try LocalVaultFileNaming.prepareDeletion(entry, in: docs)
            }.value
        } catch {
            if version == generation {
                alert = error.localizedDescription
            } else if deletingCurrentVault {
                await syncStateAfterDeletion(errorMessage: error.localizedDescription, clearPresentedVault: false)
            }
            throw error
        }

        if deletingCurrentVault {
            MobileClipboardLease.shared.clearIfOwned()
            MobileGeneratorHistory.shared.clear()
            let pendingIndex = credentialIndexTask
            credentialIndexTask = nil
            pendingIndex?.cancel()
            do {
                try await core.logOut()
                await pendingIndex?.value
                await credentialIndexer.clearAll()
            } catch {
                lockedDeletion.cancel()
                await pendingIndex?.value
                await syncStateAfterDeletion(errorMessage: error.localizedDescription, clearPresentedVault: true)
                throw error
            }
        }

        do {
            try await Task.detached(priority: .userInitiated) {
                try lockedDeletion.commitDelete()
            }.value
        } catch {
            lockedDeletion.cancel()
            if deletingCurrentVault {
                await syncStateAfterDeletion(errorMessage: error.localizedDescription, clearPresentedVault: true)
            } else if version == generation {
                alert = error.localizedDescription
            }
            throw error
        }

        if deletingCurrentVault {
            await syncStateAfterDeletion(errorMessage: nil, clearPresentedVault: true)
        } else if version == generation {
            alert = nil
        }
    }

    private func syncStateAfterDeletion(errorMessage: String?, clearPresentedVault: Bool) async {
        let remaining = await core.offlineAccount()
        let pin = await core.pinState()
        let bio = await core.touchIDState()
        if clearPresentedVault || remaining == nil {
            vault = nil
        }
        if remaining == nil {
            account = nil
            isLocalVault = false
            biometricCanEnroll = false
            biometricEnrolled = false
            pinEnrolled = false
            requiresTwoFactor = false
            pendingActiveRestoreLockGeneration = nil
            backgroundLockTracker = BackgroundAutoLockTracker()
        } else {
            account = remaining
            isLocalVault = remaining?.server.hasPrefix("local://") ?? false
            biometricCanEnroll = bio.canEnroll
            biometricEnrolled = bio.enrolled
            pinEnrolled = pin.enrolled
            if let length = pin.length { pinLength = length }
        }
        alert = errorMessage
    }

    func removeOfflineVault() async {
        guard !pending, vault == nil, account != nil else { return }
        pending = true
        sessionAuthRevision &+= 1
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
            isLocalVault = false
            biometricCanEnroll = false
            biometricEnrolled = false
            pinEnrolled = false
            requiresTwoFactor = false
            alert = nil
        } catch {
            let remaining = await core.offlineAccount()
            let pin = await core.pinState()
            guard version == generation else { return }
            account = remaining
            pinEnrolled = pin.enrolled
            if let length = pin.length { pinLength = length }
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
        sessionAuthRevision &+= 1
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
        sessionAuthRevision &+= 1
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            fixtureSyncConflictOpen = false
            fixtureAutoFillOpen = false
            fixtureTargetItem = nil
            fixtureActiveRoute = .locked
            vault = nil
            pending = false
            fixtureRouteRequest = UUID()
            return
        }
        #endif
        backgroundLockTracker.reset()
        BulkItemDragRegistry.shared.invalidate()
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
        let pendingIndex = credentialIndexTask
        credentialIndexTask = nil
        pendingIndex?.cancel()
        vault = nil
        alert = nil
        requiresTwoFactor = false
        pending = true
        lockingInProgress = true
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
                self.lockingInProgress = false
                if version == self.generation {
                    self.pending = self.deletingVaultFileInProgress
                }
                endBackgroundTask()
            }
        }
        lockTask = Task {
            defer {
                lockingInProgress = false
                if version == generation && deletingVaultFileInProgress {
                    pending = true
                }
                endBackgroundTask()
            }
            await core.lock()
            let cached = await core.offlineAccount()
            let local = await core.isLocalVault()
            if cached == nil {
                let livePresentation = try? await core.presentation()
                if livePresentation == nil {
                    await pendingIndex?.value
                    await credentialIndexer.clearAll()
                }
            }
            guard !Task.isCancelled, version == generation, !deletingCurrentVaultInProgress else { return }
            account = cached
            isLocalVault = local || (cached?.server.hasPrefix("local://") == true)
            if cached == nil {
                biometricCanEnroll = false
                biometricEnrolled = false
                pinEnrolled = false
            } else {
                await refreshBiometrics()
            }
            guard !Task.isCancelled, version == generation else { return }
            pending = deletingVaultFileInProgress
            if !deletingVaultFileInProgress && pendingActiveRestoreLockGeneration == currentLockGeneration {
                pendingActiveRestoreLockGeneration = nil
                await restore(force: true)
            }
        }
    }

    private func clearInMemoryCredentialsSynchronouslyForForcedSignOut() -> Task<Void, Never>? {
        backgroundLockTracker.reset()
        MobileClipboardLease.shared.clearIfOwned()
        MobileGeneratorHistory.shared.clear()
        toastTask?.cancel()
        toastMessage = nil
        let pendingIndex = credentialIndexTask
        credentialIndexTask = nil
        pendingIndex?.cancel()
        vault = nil
        requiresTwoFactor = false
        pendingActiveRestoreLockGeneration = nil
        return pendingIndex
    }

    private func cleanupAfterForcedSignOut(
        expectedGeneration version: Int,
        authEpoch: UInt64,
        performLogOut: Bool,
        failureAlert: String?
    ) async {
        guard authEpoch == sessionAuthRevision, !deletingCurrentVaultInProgress else { return }
        // Clear decrypted vault presentation synchronously before awaiting logout or AutoFill indexing teardown.
        let pendingIndex = version == generation
            ? clearInMemoryCredentialsSynchronouslyForForcedSignOut()
            : {
                let task = credentialIndexTask
                credentialIndexTask = nil
                task?.cancel()
                return task
            }()
        var logOutError: Error?
        if performLogOut {
            do {
                try await core.logOut()
            } catch {
                logOutError = error
            }
        }
        await pendingIndex?.value
        guard authEpoch == sessionAuthRevision, !deletingCurrentVaultInProgress else { return }
        let remaining = await core.offlineAccount()
        let livePresentation = try? await core.presentation()
        guard authEpoch == sessionAuthRevision, livePresentation == nil, !deletingCurrentVaultInProgress else { return }
        if remaining == nil {
            await credentialIndexer.clearAll()
        }
        guard authEpoch == sessionAuthRevision, !deletingCurrentVaultInProgress else { return }
        if let remaining {
            let pin = await core.pinState()
            let bio = await core.touchIDState()
            let local = await core.isLocalVault()
            guard authEpoch == sessionAuthRevision, !deletingCurrentVaultInProgress else { return }
            vault = nil
            account = remaining
            isLocalVault = local || remaining.server.hasPrefix("local://")
            biometricCanEnroll = bio.canEnroll
            biometricEnrolled = bio.enrolled
            pinEnrolled = pin.enrolled
            if let length = pin.length { pinLength = length }
            await core.lock()
        } else {
            vault = nil
            account = nil
            isLocalVault = false
            biometricCanEnroll = false
            biometricEnrolled = false
            pinEnrolled = false
        }
        if let failureAlert, !failureAlert.isEmpty {
            alert = failureAlert
        } else if let logOutError {
            alert = logOutError.localizedDescription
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return }
        #endif
        await core.releaseStoreOwnershipForBackground()
    }

    func cancelBackgroundStoreRelease() async {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return }
        #endif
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
        case server = "server"
        case localFile = "localFile"
        var id: Self { self }
        var title: String {
            switch self {
            case .server: L10n("auth.mode.self_hosted")
            case .localFile: L10n("auth.mode.local_vault")
            }
        }
    }
    private enum LocalVaultAction: String, CaseIterable, Identifiable {
        case openExisting = "openExisting"
        case createNew = "createNew"
        var id: Self { self }
        var title: String {
            switch self {
            case .openExisting: L10n("auth.local.open_existing")
            case .createNew: L10n("auth.local.create_new")
            }
        }
    }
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
    @State private var localVaultFiles: [LocalVaultFileEntry] = []
    @State private var pendingDeleteLocalVault: LocalVaultFileEntry?
    @State private var localVaultDeleteError: String?
    @State private var showsHealth = false
    @State private var didAutoPromptBiometrics = false
    @State private var openingAutoFillSettings = false
    @State private var autoFillGuidanceMessage: String?
    @State private var pickingEmptyVaultImportFile = false
    @State private var emptyVaultImportPlan: VaultImportPlan?
    @State private var emptyVaultImportDuplicateStrategy: VaultImportDuplicateStrategy = .skip
    @State private var emptyVaultImportCommitInProgress = false
    @State private var emptyVaultImportStatus: String?
    #if CLAVIGER_WRITE_BUILD
    private enum VaultSheet: String, Identifiable {
        case lifecycle, create
        var id: String { rawValue }
    }
    @State private var sheet: VaultSheet?
    @State private var confirmCloseCheck = false
    @State private var confirmResetHistory = false
    @State private var editMode: EditMode = .inactive
    @State private var selectedItemIDs: Set<UUID> = []
    @State private var showsBulkMoveSheet = false
    @State private var dropTargetedFolderID: UUID?
    @State private var bulkRepromptTarget: MobileBulkRepromptTarget?
    @State private var bulkRepromptPassword = ""
    @State private var bulkRepromptError: String?
    @State private var bulkRepromptSubmitting = false
    #endif

    var body: some View {
        #if CLAVIGER_WRITE_BUILD
        navigation
            .sheet(item: $sheet, onDismiss: { model.pendingOTPAuthPayload = nil }) { sheet in
                Group {
                    switch sheet {
                    case .lifecycle: MobileLifecycleSheet(model: model)
                    case .create: MobileCreateSheet(model: model, initialOTPAuth: model.pendingOTPAuthPayload)
                    }
                }
                .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
            }
            .sheet(isPresented: $showsBulkMoveSheet) {
                MobileBulkMoveFolderSheet(
                    items: selectedBulkItems,
                    folders: model.vault?.folders ?? [],
                    onSelect: { folderID in
                        showsBulkMoveSheet = false
                        requestMobileBulkMove(items: selectedBulkItems, to: folderID)
                    }
                )
                .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
            }
            .sheet(item: $bulkRepromptTarget) { target in
                MobileBulkRepromptSheet(
                    count: target.ids.count,
                    isRemove: target.folderID == nil,
                    password: $bulkRepromptPassword,
                    errorText: bulkRepromptError,
                    submitting: bulkRepromptSubmitting,
                    onCancel: {
                        bulkRepromptTarget = nil
                        bulkRepromptPassword = ""
                        bulkRepromptError = nil
                        bulkRepromptSubmitting = false
                    },
                    onConfirm: {
                        let entered = bulkRepromptPassword
                        guard !entered.isEmpty, !bulkRepromptSubmitting else { return }
                        bulkRepromptSubmitting = true
                        bulkRepromptError = nil
                        Task { @MainActor in
                            defer { bulkRepromptSubmitting = false }
                            do {
                                _ = try await model.bulkMoveFolder(target.ids, to: target.folderID, passwordProof: entered)
                                bulkRepromptTarget = nil
                                bulkRepromptPassword = ""
                                bulkRepromptError = nil
                                selectedItemIDs = []
                                editMode = .inactive
                            } catch PilotError.wrongPassword {
                                bulkRepromptError = PilotError.wrongPassword.errorDescription
                            } catch {
                                bulkRepromptError = (error as? PilotError)?.errorDescription ?? L10n("common.generic_error")
                            }
                        }
                    }
                )
                .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
            }
            .onChange(of: selectedItemIsVisible) {
                if !selectedItemIsVisible { path = [] }
            }
            .onChange(of: model.vault != nil) {
                if model.vault == nil {
                    dismissWriterControls()
                } else if model.pendingOTPAuthPayload != nil, model.vault?.itemCreation == .available {
                    sheet = .create
                }
            }
            .onChange(of: model.pendingOTPAuthPayload) { _, payload in
                if payload != nil, model.vault?.itemCreation == .available {
                    sheet = .create
                }
            }
            .alert(L10n("vault.save_check.close_title"), isPresented: $confirmCloseCheck) {
                Button(L10n("vault.save_check.keep_checking"), role: .cancel) {}
                Button(L10n("vault.save_check.close_button")) { Task { await model.acknowledgeCreate(closeUnconfirmed: true) } }
            } message: {
                Text(L10n("vault.save_check.close_message"))
            }
            .alert(L10n("vault.save_check.reset_title"), isPresented: $confirmResetHistory) {
                Button(L10n("common.cancel"), role: .cancel) {}
                Button(L10n("vault.save_check.reset_button")) { Task { await model.acknowledgeCreate(resetHistory: true) } }
            } message: {
                Text(L10n("vault.save_check.reset_message"))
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
                Text(L10n("vault.save_check.saved")).accessibilityIdentifier("CreateStatus")
                Button(L10n("common.done")) { Task { await model.acknowledgeCreate() } }
                    .accessibilityIdentifier("AcknowledgeCreate")
            }
        case .uncertain:
            Section {
                Text(model.vault?.stale == true ? L10n("vault.save_check.unconfirmed_online")
                     : L10n("vault.save_check.unconfirmed_sync"))
                    .accessibilityIdentifier("CreateStatus")
                Button(L10n("vault.save_check.check_now")) { Task { await model.sync() } }.accessibilityIdentifier("CheckCreate")
                    .disabled(model.vault?.stale != false)
                Button(L10n("vault.save_check.close_button")) { confirmCloseCheck = true }
            }
        case .historyUnavailable:
            Section {
                Text(L10n("vault.save_check.history_unavailable")).accessibilityIdentifier("CreateStatus")
                Button(L10n("vault.save_check.reset_button")) { confirmResetHistory = true }
            }
        default: EmptyView()
        }
    }

    private func dismissWriterControls() {
        sheet = nil
        confirmCloseCheck = false
        confirmResetHistory = false
        editMode = .inactive
        selectedItemIDs = []
        showsBulkMoveSheet = false
        dropTargetedFolderID = nil
        bulkRepromptTarget = nil
        bulkRepromptPassword = ""
        bulkRepromptError = nil
        bulkRepromptSubmitting = false
    }

    private var selectedBulkItems: [ItemSummary] {
        guard !selectedItemIDs.isEmpty else { return [] }
        return filteredItems.filter { selectedItemIDs.contains($0.id) }
    }

    private func mobileDragRefs(for item: ItemSummary) -> [WorkspaceItemRef] {
        if editMode.isEditing, selectedItemIDs.contains(item.id), selectedItemIDs.count > 1 {
            return selectedBulkItems.map { WorkspaceItemRef(vaultID: nil, itemID: $0.id) }
        }
        return [WorkspaceItemRef(vaultID: nil, itemID: item.id)]
    }

    private func handleMobileFolderDrop(tokens: [String], folderID: UUID) -> Bool {
        guard let vault = model.vault, !vault.stale else { return false }
        var ids: [UUID] = []
        var seen = Set<UUID>()
        for token in tokens {
            guard let refs = BulkItemDragRegistry.shared.consume(token) else { continue }
            for ref in refs where ref.vaultID == nil && seen.insert(ref.itemID).inserted {
                ids.append(ref.itemID)
            }
        }
        guard !ids.isEmpty else { return false }
        let byID = Dictionary(vault.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let items = ids.compactMap { byID[$0] }
        let eval = BulkMoveSelectionPolicy.evaluate(
            selectedItems: items,
            availableFolders: vault.folders,
            isVaultStale: vault.stale
        )
        guard eval.canMoveToFolder else { return false }
        requestMobileBulkMove(items: items, to: folderID)
        return true
    }

    private func requestMobileBulkMove(items: [ItemSummary], to folderID: UUID?) {
        guard let vault = model.vault, !vault.stale else { return }
        let eval = BulkMoveSelectionPolicy.evaluate(
            selectedItems: items,
            availableFolders: vault.folders,
            isVaultStale: vault.stale
        )
        let willMove = eval.movableItems.filter { $0.folderID != folderID }
        let allIDs = items.map(\.id)
        guard !willMove.isEmpty else {
            if !allIDs.isEmpty {
                Task { @MainActor in
                    do {
                        _ = try await model.bulkMoveFolder(allIDs, to: folderID)
                    } catch {
                        model.presentAlert((error as? PilotError)?.errorDescription ?? L10n("common.generic_error"))
                    }
                }
            }
            return
        }
        if willMove.contains(where: \.reprompt) {
            bulkRepromptPassword = ""
            bulkRepromptError = nil
            bulkRepromptSubmitting = false
            bulkRepromptTarget = MobileBulkRepromptTarget(
                ids: allIDs,
                folderID: folderID
            )
            return
        }
        Task { @MainActor in
            do {
                _ = try await model.bulkMoveFolder(allIDs, to: folderID)
                selectedItemIDs = []
                editMode = .inactive
            } catch {
                model.presentAlert((error as? PilotError)?.errorDescription ?? L10n("common.generic_error"))
            }
        }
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
                            .privacySensitive()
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
                        .privacySensitive()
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
            .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
        }
        .sheet(isPresented: $showsSettings) {
            MobileSettingsSheet(model: model, lockOnFold: $lockOnFold, isModal: true)
                .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
        }
        .sheet(isPresented: $showsGenerator) {
            MobileGeneratorView(
                onCopy: { model.copyToClipboard($0, label: L10n("item.field.password")) },
                startEmpty: model.isFixtureEmptyGenerator
            )
            .id(model.fixtureNavigationToken)
            .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
        }
        #if CLAVIGER_FIXTURE_BUILD
        .sheet(isPresented: Bindable(model).fixtureSyncConflictOpen) {
            MobileFixtureSyncConflictView(model: model)
                .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
        }
        .sheet(isPresented: Bindable(model).fixtureAutoFillOpen) {
            MobileFixtureAutoFillView(model: model)
                .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
        }
        .onChange(of: model.fixtureRouteRequest) {
            applyFixtureNavigation()
        }
        #endif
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
        .confirmationDialog(L10n("auth.remove_offline.title"), isPresented: $confirmRemoval) {
            Button(L10n("auth.remove_offline.button"), role: .destructive) {
                Task { await model.removeOfflineVault() }
            }
        } message: {
            Text(model.isLocalVault
                 ? L10n("auth.remove_offline.local_msg")
                 : L10n("auth.remove_offline.online_msg"))
        }
        .modifier(DeleteLocalVaultAlert(entry: $pendingDeleteLocalVault) { target in
            Task { await deleteLocalVaultEntry(target) }
        })
        .modifier(DeleteLocalVaultErrorAlert(error: $localVaultDeleteError))
        .modifier(AutoFillGuidanceAlert(message: $autoFillGuidanceMessage))
        .onChange(of: model.vault == nil) {
            if model.vault == nil {
                pickingEmptyVaultImportFile = false
                emptyVaultImportPlan = nil
                emptyVaultImportCommitInProgress = false
                emptyVaultImportStatus = nil
            }
        }
        .fileImporter(
            isPresented: $pickingEmptyVaultImportFile,
            allowedContentTypes: mobileImportAllowedContentTypes,
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                do {
                    emptyVaultImportPlan = try model.prepareImportPlan(from: url)
                    emptyVaultImportDuplicateStrategy = .skip
                    emptyVaultImportStatus = nil
                } catch {
                    emptyVaultImportStatus = L10n("import.failed_fmt", error.localizedDescription)
                }
            case .failure(let error):
                emptyVaultImportStatus = L10n("import.open_file_failed_fmt", error.localizedDescription)
            }
        }
        .sheet(isPresented: Binding(
            get: { emptyVaultImportPlan != nil },
            set: { if !$0 { emptyVaultImportPlan = nil } }
        )) {
            if let plan = emptyVaultImportPlan {
                MobileImportPreviewSheet(
                    plan: plan,
                    duplicateStrategy: $emptyVaultImportDuplicateStrategy,
                    importing: $emptyVaultImportCommitInProgress,
                    onCancel: { emptyVaultImportPlan = nil },
                    onCommit: {
                        emptyVaultImportCommitInProgress = true
                        Task {
                            do {
                                let res = try await model.commitImport(plan, duplicateStrategy: emptyVaultImportDuplicateStrategy)
                                emptyVaultImportPlan = nil
                                emptyVaultImportCommitInProgress = false
                                emptyVaultImportStatus = L10n("import.mobile_done_fmt", res.importedCount, res.createdFolderCount, res.skippedDuplicateCount)
                            } catch {
                                emptyVaultImportCommitInProgress = false
                                emptyVaultImportStatus = L10n("import.failed_fmt", error.localizedDescription)
                            }
                        }
                    }
                )
                .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
            }
        }
    }

    private func refreshLocalVaultFiles() {
        Task {
            await refreshLocalVaultFilesAsync()
        }
    }

    private func refreshLocalVaultFilesAsync() async {
        localVaultFiles = await model.listLocalVaultFiles()
        if let selectedLocalVaultURL,
           LocalVaultFileNaming.isManagedLocalVaultURL(selectedLocalVaultURL, in: model.localVaultDocumentsDirectory),
           !FileManager.default.fileExists(atPath: selectedLocalVaultURL.path) {
            self.selectedLocalVaultURL = nil
        }
    }

    private func deleteLocalVaultEntry(_ target: LocalVaultFileEntry) async {
        let deletedPath = target.url.standardizedFileURL.resolvingSymlinksInPath().path
        do {
            try await model.deleteLocalVaultFile(target)
            if selectedLocalVaultURL?.standardizedFileURL.resolvingSymlinksInPath().path == deletedPath {
                selectedLocalVaultURL = nil
                password = ""
            }
            await refreshLocalVaultFilesAsync()
        } catch {
            localVaultDeleteError = error.localizedDescription
            await refreshLocalVaultFilesAsync()
        }
    }

    private func openSystemAutoFillSettings() {
        guard !openingAutoFillSettings else { return }
        openingAutoFillSettings = true
        Task {
            defer { openingAutoFillSettings = false }
            switch await model.openSystemAutoFillSettings() {
            case .openedCredentialProviderSettings:
                break
            case .openedAppSettingsFallback, .failed:
                if model.autofillEnabled != true {
                    autoFillGuidanceMessage = localizedAutoFillManualGuidance
                }
            }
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
                    .privacySensitive()
                    .navigationTitle("Claviger")
                    .navigationDestination(for: ItemSummary.self) { item in
                        MobileItem(item: item, model: model, secretMaskGeneration: secretMaskGeneration)
                            .privacySensitive()
                    }
                    .toolbar { vaultToolbar(isCompact: true, supportsDeskDisplay: supportsDeskDisplay) }
                    #if CLAVIGER_WRITE_BUILD
                    .environment(\.editMode, $editMode)
                    .onChange(of: editMode) { _, newMode in
                        if !newMode.isEditing && !selectedItemIDs.isEmpty {
                            selectedItemIDs = []
                        }
                    }
                    #endif
            }
            .tabItem { Label(L10n("nav.vault"), systemImage: "shield.fill") }
            .tag(CompactTab.vault)

            MobileGeneratorView(
                onCopy: { model.copyToClipboard($0, label: L10n("item.field.password")) },
                startEmpty: model.isFixtureEmptyGenerator
            )
            .id(model.fixtureNavigationToken)
            .tabItem {
                    Label(L10n("nav.generator"), systemImage: "dice.fill")
                        .accessibilityIdentifier("generator-button")
                }
                .tag(CompactTab.generator)

            MobileVaultHealth(model: model, lock: lock, isModal: false) { item in
                guard model.vault?.items.contains(where: { $0.id == item.id }) == true else { return }
                resetFilters()
                selectedItem = item
                path = [item]
                selectedTab = .vault
            }
            .tabItem { Label(L10n("nav.health"), systemImage: "checkmark.shield.fill") }
            .tag(CompactTab.health)

            MobileSettingsSheet(model: model, lockOnFold: $lockOnFold, isModal: false)
                .tabItem {
                    Label(L10n("nav.settings"), systemImage: "gearshape.fill")
                        .accessibilityIdentifier("settings-button")
                }
                .tag(CompactTab.settings)
        }
    }

    private func bookDualNavigation(containerWidth: CGFloat, verticalCrease: CreaseGeometry?, supportsDeskDisplay: Bool) -> some View {
        let split = FoldableLayout.bookSplitMetrics(containerWidth: containerWidth, verticalCrease: verticalCrease)
        let halfGutter = split.effectiveGutter / 2
        return NavigationSplitView(columnVisibility: .constant(.doubleColumn)) {
            vaultListContent(useNavigationLinks: false, isCompact: false)
                .privacySensitive()
                .navigationTitle("Claviger")
                .toolbarTitleDisplayMode(.inline)
                .toolbar { vaultToolbar(isCompact: false, supportsDeskDisplay: supportsDeskDisplay) }
                #if CLAVIGER_WRITE_BUILD
                .environment(\.editMode, $editMode)
                .onChange(of: editMode) { _, newMode in
                    if !newMode.isEditing && !selectedItemIDs.isEmpty {
                        selectedItemIDs = []
                    }
                }
                #endif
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
                Section(L10n("nav.library")) {
                    Button(L10n("nav.all_items"), systemImage: "tray.full") { resetFilters() }
                    Button(L10n("nav.favorites"), systemImage: "star.fill") { favoritesOnly = true }
                    ForEach([ItemKind.login, .note, .card, .identity], id: \.self) { kind in
                        Button(kind.label, systemImage: kind.symbol) { itemKind = kind }
                    }
                }
                if let folders = model.vault?.folders, !folders.isEmpty {
                    Section(L10n("nav.folders")) {
                        ForEach(folders) { folder in
                            mobileSidebarFolderRow(folder)
                        }
                    }
                }
                Section(L10n("nav.tools")) {
                    Button(L10n("nav.generator"), systemImage: "dice.fill") { showsGenerator = true }
                        .accessibilityIdentifier("generator-button")
                    Button(L10n("nav.vault_health"), systemImage: "checkmark.shield") { showsHealth = true }
                        .accessibilityIdentifier("VaultHealth")
                    Button(L10n("nav.settings"), systemImage: "gearshape") { showsSettings = true }
                        .accessibilityIdentifier("settings-button")
                }
            }
            .navigationTitle(L10n("nav.library"))
        } content: {
            vaultListContent(useNavigationLinks: false, isCompact: false)
                .privacySensitive()
                .navigationTitle("Claviger")
                .toolbarTitleDisplayMode(.inline)
                .toolbar { vaultToolbar(isCompact: false, supportsDeskDisplay: supportsDeskDisplay) }
                #if CLAVIGER_WRITE_BUILD
                .environment(\.editMode, $editMode)
                .onChange(of: editMode) { _, newMode in
                    if !newMode.isEditing && !selectedItemIDs.isEmpty {
                        selectedItemIDs = []
                    }
                }
                #endif
        } detail: {
            NavigationStack {
                inspectorDetail
            }
        }
        .navigationSplitViewStyle(.balanced)
    }

    @ViewBuilder
    private func mobileSidebarFolderRow(_ folder: VaultFolder) -> some View {
        #if CLAVIGER_WRITE_BUILD
        let isDropTarget = dropTargetedFolderID == folder.id
        Button(folder.name, systemImage: "folder") { folderScope = .folder(folder.id) }
            .padding(.vertical, MobileMetrics.Spacing.xxs)
            .padding(.horizontal, MobileMetrics.Spacing.xs)
            .listRowBackground(
                RoundedRectangle(cornerRadius: MobileMetrics.Radius.subtle, style: .continuous)
                    .fill(isDropTarget ? Color.accentColor.opacity(MobileMetrics.Opacity.selectedRow) : Color.clear)
                    .overlay(
                        RoundedRectangle(cornerRadius: MobileMetrics.Radius.subtle, style: .continuous)
                            .stroke(isDropTarget ? Color.accentColor : Color.clear, lineWidth: MobileMetrics.Stroke.hairline)
                    )
            )
            .dropDestination(for: String.self) { tokens, _ in
                handleMobileFolderDrop(tokens: tokens, folderID: folder.id)
            } isTargeted: { targeted in
                if targeted {
                    dropTargetedFolderID = folder.id
                } else if dropTargetedFolderID == folder.id {
                    dropTargetedFolderID = nil
                }
            }
        #else
        Button(folder.name, systemImage: "folder") { folderScope = .folder(folder.id) }
        #endif
    }

    @ViewBuilder
    private var inspectorDetail: some View {
        if let active = selectedItem, model.vault?.items.contains(where: { $0.id == active.id }) == true {
            MobileItem(item: active, model: model, secretMaskGeneration: secretMaskGeneration)
                .privacySensitive()
                .id(active.id)
        } else {
            ContentUnavailableView(L10n("item.select_prompt"), systemImage: "key.fill",
                                   description: Text(L10n("item.select_subtitle")))
        }
    }

    @ViewBuilder
    private func vaultListContent(useNavigationLinks: Bool, isCompact: Bool) -> some View {
        if let vault = model.vault {
            let items = filteredItems
            #if CLAVIGER_WRITE_BUILD
            let listView = List(selection: $selectedItemIDs) {
                vaultListSections(vault: vault, items: items, useNavigationLinks: useNavigationLinks, isCompact: isCompact)
            }
            .onChange(of: items.map(\.id)) { _, visible in
                if !selectedItemIDs.isEmpty {
                    let pruned = selectedItemIDs.intersection(visible)
                    if pruned != selectedItemIDs {
                        selectedItemIDs = pruned
                    }
                }
            }
            #else
            let listView = List {
                vaultListSections(vault: vault, items: items, useNavigationLinks: useNavigationLinks, isCompact: isCompact)
            }
            #endif
            listView
            .listStyle(.insetGrouped)
            .refreshable { await model.sync() }
            .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: L10n("vault.search.placeholder_ios"))
            .safeAreaInset(edge: .top, spacing: MobileMetrics.Spacing.none) {
                filterChipStrip(vault: vault)
            }
            .disabled(model.pending)
            .safeAreaInset(edge: .bottom, spacing: MobileMetrics.Spacing.none) {
                VStack(spacing: MobileMetrics.Spacing.none) {
                    #if CLAVIGER_WRITE_BUILD
                    if editMode.isEditing && !vault.stale {
                        bulkSelectionBottomBar(items: items)
                    }
                    #endif
                    if let alert = model.alert {
                        Text(alert).font(.footnote).padding(MobileMetrics.Spacing.sm).frame(maxWidth: .infinity)
                            .background {
                                if reduceTransparency {
                                    Color(uiColor: .secondarySystemBackground).ignoresSafeArea(edges: .bottom)
                                } else {
                                    Rectangle().fill(.regularMaterial).ignoresSafeArea(edges: .bottom)
                                }
                            }
                    } else if vault.stale {
                        Text(L10n("vault.status.offline_snapshot")).font(.footnote).padding(MobileMetrics.Spacing.sm).frame(maxWidth: .infinity)
                            .background {
                                if reduceTransparency {
                                    Color(uiColor: .secondarySystemBackground).ignoresSafeArea(edges: .bottom)
                                } else {
                                    Rectangle().fill(.regularMaterial).ignoresSafeArea(edges: .bottom)
                                }
                            }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func vaultListSections(
        vault: VaultPresentation,
        items: [ItemSummary],
        useNavigationLinks: Bool,
        isCompact: Bool
    ) -> some View {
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
                            Text(L10n("nav.vault_health"))
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                            Text(L10n("vault.health.banner_subtitle"))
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
                let isTrulyEmptyVault = vault.items.isEmpty
                    && query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    && !favoritesOnly
                    && itemKind == nil
                    && folderScope == .all
                    && collectionID == nil
                if isTrulyEmptyVault {
                    ContentUnavailableView {
                        Label(L10n("vault.empty.no_items"), systemImage: "lock.square.stack")
                    } description: {
                        VStack(spacing: MobileMetrics.Spacing.xs) {
                            Text(L10n("import.subtitle.supported"))
                            if let status = emptyVaultImportStatus {
                                Text(status)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    } actions: {
                        VStack(spacing: MobileMetrics.Inset.item) {
                            Button {
                                emptyVaultImportStatus = nil
                                pickingEmptyVaultImportFile = true
                            } label: {
                                Label(L10n("import.title"), systemImage: "square.and.arrow.down")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.pending)
                            .accessibilityIdentifier("MobileEmptyVaultImportButton")

                            #if CLAVIGER_WRITE_BUILD
                            Button {
                                sheet = .create
                            } label: {
                                Label(L10n("item.action.new"), systemImage: "plus")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .disabled(model.pending)
                            .accessibilityIdentifier("MobileEmptyVaultNewItemButton")
                            #endif
                        }
                        .frame(maxWidth: MobileMetrics.Control.emptyVaultActionMaxWidth)
                    }
                    .listRowBackground(Color.clear)
                } else {
                    ContentUnavailableView(
                        L10n("vault.empty.no_matching_items"),
                        systemImage: "magnifyingglass",
                        description: Text(L10n("vault.empty.adjust_filters"))
                    )
                    .listRowBackground(Color.clear)
                }
            } else {
                ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                    #if CLAVIGER_WRITE_BUILD
                    if editMode.isEditing {
                        if useNavigationLinks {
                            vaultItemRow(item)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                                .tag(item.id)
                                .accessibilityIdentifier(index == 0 ? "vault-first-item" : "vault-item-\(item.id.uuidString)")
                        } else {
                            vaultItemRow(item)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                                .tag(item.id)
                                .accessibilityIdentifier(index == 0 ? "vault-first-item" : "vault-item-\(item.id.uuidString)")
                                .draggable(BulkItemDragRegistry.shared.register(mobileDragRefs(for: item)))
                        }
                    } else if useNavigationLinks {
                        NavigationLink(value: item) {
                            vaultItemRow(item)
                        }
                        .tag(item.id)
                        .accessibilityIdentifier(index == 0 ? "vault-first-item" : "vault-item-\(item.id.uuidString)")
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
                        .tag(item.id)
                        .accessibilityIdentifier(index == 0 ? "vault-first-item" : "vault-item-\(item.id.uuidString)")
                        .listRowBackground(
                            isSelected
                                ? Color.accentColor.opacity(MobileMetrics.Opacity.selectedRow)
                                : Color(uiColor: .secondarySystemGroupedBackground)
                        )
                        .draggable(BulkItemDragRegistry.shared.register(mobileDragRefs(for: item)))
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            trailingSwipeActions(for: item)
                        }
                        .swipeActions(edge: .leading, allowsFullSwipe: true) {
                            leadingSwipeActions(for: item)
                        }
                        .contextMenu { itemContextMenu(for: item) }
                    }
                    #else
                    if useNavigationLinks {
                        NavigationLink(value: item) {
                            vaultItemRow(item)
                        }
                        .accessibilityIdentifier(index == 0 ? "vault-first-item" : "vault-item-\(item.id.uuidString)")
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
                        .accessibilityIdentifier(index == 0 ? "vault-first-item" : "vault-item-\(item.id.uuidString)")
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
                    #endif
                }
            }
        }
    }

    #if CLAVIGER_WRITE_BUILD
    private func bulkSelectionBottomBar(items: [ItemSummary]) -> some View {
        let selected = items.filter { selectedItemIDs.contains($0.id) }
        let allSelected = !items.isEmpty && selected.count == items.count
        return VStack(spacing: MobileMetrics.Spacing.none) {
            HStack(spacing: MobileMetrics.Spacing.sm) {
                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                    Text(L10n("bulk.selected_count_fmt", selected.count))
                        .font(.subheadline.weight(.semibold))
                        .monospacedDigit()
                    Button(allSelected ? L10n("bulk.clear_selection") : L10n("bulk.select_all")) {
                        if allSelected {
                            selectedItemIDs = []
                        } else {
                            selectedItemIDs = Set(items.map(\.id))
                        }
                    }
                    .font(.caption.weight(.medium))
                    .frame(minHeight: MobileMetrics.Touch.minTarget)
                    .contentShape(Rectangle())
                    .accessibilityIdentifier("MobileBulkSelectAllToggle")
                }
                Spacer(minLength: MobileMetrics.Spacing.xs)
                Button {
                    showsBulkMoveSheet = true
                } label: {
                    Label(L10n("bulk.move_to_folder"), systemImage: "folder")
                        .frame(minHeight: MobileMetrics.Touch.minTarget)
                }
                .buttonStyle(.borderedProminent)
                .disabled(selected.isEmpty || model.pending)
                .accessibilityIdentifier("MobileBulkMoveToFolderButton")
            }
            .padding(.horizontal, MobileMetrics.Spacing.lg)
            .padding(.vertical, MobileMetrics.Spacing.sm)
            .background {
                if reduceTransparency {
                    Color(uiColor: .systemBackground).ignoresSafeArea(edges: .bottom)
                } else {
                    Color(uiColor: .systemBackground).ignoresSafeArea(edges: .bottom)
                        .overlay(.regularMaterial)
                }
            }
        }
    }
    #endif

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
                        .accessibilityLabel(L10n("item.badge.favorite"))
                }
                if item.hasTOTP {
                    Image(systemName: "clock")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel(L10n("item.badge.has_otp"))
                }
                if item.reprompt {
                    Image(systemName: "lock.shield.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .accessibilityLabel(L10n("item.badge.protected"))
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
                    Task { try? await model.copyField("password", label: L10n("item.field.password"), in: item, proof: nil) }
                } label: {
                    Label(L10n("item.field.password"), systemImage: "key.fill")
                }
                .tint(.blue)

                Button {
                    Task { try? await model.copyField("username", label: L10n("item.field.username"), in: item, proof: nil) }
                } label: {
                    Label(L10n("item.field.username"), systemImage: "person.fill")
                }
                .tint(.indigo)
            } else if item.kind == .card {
                Button {
                    Task { try? await model.copyField("number", label: L10n("item.field.card_number_full"), in: item, proof: nil) }
                } label: {
                    Label(L10n("item.field.card_number_full"), systemImage: "creditcard.fill")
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
                Label(item.favorite ? L10n("item.action.unfavorite") : L10n("item.badge.favorite"), systemImage: item.favorite ? "star.slash" : "star.fill")
            }
            .tint(.orange)
        }
        #endif
    }

    @ViewBuilder
    private func itemContextMenu(for item: ItemSummary) -> some View {
        if !item.reprompt {
            if item.kind == .login {
                Button(L10n("app.menu.copy_username"), systemImage: "person") {
                    Task { try? await model.copyField("username", label: L10n("item.field.username"), in: item, proof: nil) }
                }
                Button(L10n("app.menu.copy_password"), systemImage: "key") {
                    Task { try? await model.copyField("password", label: L10n("item.field.password"), in: item, proof: nil) }
                }
            }
            if item.hasTOTP {
                Button(L10n("app.menu.copy_otp"), systemImage: "clock") {
                    Task { try? await model.copyTOTP(in: item, proof: nil) }
                }
            }
            #if CLAVIGER_WRITE_BUILD
            if model.vault?.stale == false && item.collectionIDs.isEmpty {
                Divider()
                Button(item.favorite ? L10n("item.action.remove_favorite") : L10n("item.action.add_favorite"),
                       systemImage: item.favorite ? "star.slash" : "star") {
                    Task { await model.toggleFavorite(for: item) }
                }
                Menu {
                    if let folders = model.vault?.folders, !folders.isEmpty {
                        ForEach(folders) { folder in
                            Button(folder.name, systemImage: "folder") {
                                requestMobileBulkMove(items: [item], to: folder.id)
                            }
                        }
                    } else {
                        Text(L10n("bulk.no_folders"))
                    }
                } label: {
                    Label(L10n("bulk.move_to_folder"), systemImage: "folder")
                }
                .disabled(model.vault?.folders.isEmpty ?? true)
                if item.folderID != nil {
                    Button(L10n("bulk.remove_from_folder"), systemImage: "folder.badge.minus") {
                        requestMobileBulkMove(items: [item], to: nil)
                    }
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

                quickFilterChip(L10n("common.all"), isSelected: itemKind == nil && !favoritesOnly && folderScope == .all && collectionID == nil) {
                    itemKind = nil
                    favoritesOnly = false
                    folderScope = .all
                    collectionID = nil
                }
                quickFilterChip(L10n("nav.favorites"), systemImage: "star.fill", isSelected: favoritesOnly) {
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
        .mask {
            HStack(spacing: MobileMetrics.Spacing.none) {
                Rectangle().fill(Color.black)
                LinearGradient(
                    colors: [Color.black, Color.clear],
                    startPoint: .leading,
                    endPoint: .trailing
                )
                .frame(width: MobileMetrics.Spacing.xl)
            }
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
                if favoritesOnly { Label(L10n("nav.favorites"), systemImage: "checkmark") }
                else { Text(L10n("nav.favorites")) }
            }
            Picker(L10n("vault.filter.item_type"), selection: $itemKind) {
                Text(L10n("vault.filter.all_types")).tag(nil as ItemKind?)
                ForEach([ItemKind.login, .note, .card, .identity], id: \.self) { kind in
                    Text(kind.label).tag(Optional(kind))
                }
            }
        } label: {
            HStack(spacing: MobileMetrics.Spacing.xs) {
                Image(systemName: favoritesOnly ? "star.fill" : "line.3.horizontal.decrease.circle")
                    .font(.caption)
                Text(itemKind?.label ?? L10n("vault.filter.title"))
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
        .accessibilityLabel(L10n("vault.filter.vault_filters"))
        .accessibilityValue([itemKind?.label ?? L10n("vault.filter.all_types"), favoritesOnly ? L10n("nav.favorites") : nil]
            .compactMap { $0 }.joined(separator: ", "))
        .accessibilityIdentifier("VaultFilters")
    }

    private func folderMenuChip(_ folders: [VaultFolder]) -> some View {
        Menu {
            Picker(L10n("editor.folder"), selection: $folderScope) {
                Text(L10n("vault.filter.all_folders")).tag(FolderScope.all)
                Text(L10n("editor.no_folder")).tag(FolderScope.unfiled)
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
            Picker(L10n("vault.filter.collection"), selection: $collectionID) {
                Text(L10n("vault.filter.all_collections")).tag(nil as UUID?)
                ForEach(collections) { collection in
                    Text(collection.name).tag(Optional(collection.id))
                }
            }
        } label: {
            HStack(spacing: MobileMetrics.Spacing.xs) {
                Image(systemName: "rectangle.stack")
                    .font(.caption)
                Text(collections.first(where: { $0.id == collectionID })?.name ?? L10n("nav.collections"))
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
            #if CLAVIGER_WRITE_BUILD
            if editMode.isEditing || (model.vault?.stale == false && !filteredItems.isEmpty && (!isCompact || path.isEmpty)) {
                ToolbarItem(placement: .topBarLeading) {
                    EditButton()
                        .accessibilityIdentifier("MobileBulkSelectToggle")
                        .disabled(model.pending)
                }
            }
            #endif
            ToolbarItemGroup(placement: .topBarTrailing) {
                #if CLAVIGER_WRITE_BUILD
                if path.isEmpty && model.vault?.itemCreation == .available && !editMode.isEditing {
                    Button(L10n("item.action.new"), systemImage: "plus") { sheet = .create }
                        .accessibilityIdentifier("CreateItem")
                        .disabled(model.pending)
                }
                Button(L10n("nav.archive_and_trash"), systemImage: "archivebox") { sheet = .lifecycle }
                    .accessibilityIdentifier("ArchiveTrash")
                    .disabled(model.pending)
                #endif
                if isCompact && supportsDeskDisplay {
                    Button(L10n("nav.desk_display"), systemImage: "rectangle.split.1x2") {
                        deskDisplayMode.toggle()
                    }
                    .accessibilityIdentifier("DeskDisplayToggle")
                }
                if !isCompact {
                    Menu {
                        Button(L10n("nav.generator"), systemImage: "dice") {
                            showsGenerator = true
                        }
                        .accessibilityIdentifier("generator-button")
                        if supportsDeskDisplay {
                            Button(L10n("nav.desk_display"), systemImage: "rectangle.split.1x2") {
                                deskDisplayMode.toggle()
                            }
                            .accessibilityIdentifier("DeskDisplayToggle")
                        }
                        Button(L10n("vault.toolbar.sync"), systemImage: "arrow.clockwise") {
                            path = []
                            selectedItem = nil
                            Task { await model.sync() }
                        }
                        .disabled(model.pending)
                        Divider()
                        Button(L10n("nav.settings"), systemImage: "gearshape") {
                            showsSettings = true
                        }
                        .accessibilityIdentifier("settings-button")
                    } label: {
                        Label(L10n("common.actions"), systemImage: "ellipsis.circle")
                    }
                    .accessibilityIdentifier("MobileSidebarMoreMenu")
                }
                Button(L10n("vault.toolbar.lock"), systemImage: "lock", action: lock)
            }
        }
    }

    #if CLAVIGER_FIXTURE_BUILD
    private func applyFixtureNavigation() {
        showsSettings = false
        showsGenerator = false
        showsHealth = false
        emptyVaultImportPlan = nil
        #if CLAVIGER_WRITE_BUILD
        sheet = nil
        showsBulkMoveSheet = false
        bulkRepromptTarget = nil
        #endif
        switch model.fixtureActiveRoute {
        case .vault:
            selectedTab = .vault
            selectedItem = nil
            path = []
        case .itemDetail, .itemEdit, .largeType, .verification:
            selectedTab = .vault
            let target = model.fixtureTargetItem ?? FaberRoute.SyntheticVault.items.first
            if let target {
                selectedItem = target
                path = [target]
            }
        case .generator:
            if horizontalSizeClass == .compact {
                selectedTab = .generator
            } else {
                showsGenerator = true
            }
        case .settings:
            if horizontalSizeClass == .compact {
                selectedTab = .settings
            } else {
                showsSettings = true
            }
        case .health:
            if horizontalSizeClass == .compact {
                selectedTab = .vault
            }
            showsHealth = true
        case .itemCreate, .qrscanner:
            selectedTab = .vault
            #if CLAVIGER_WRITE_BUILD
            sheet = .create
            #endif
        case .itemLifecycle:
            selectedTab = .vault
            #if CLAVIGER_WRITE_BUILD
            sheet = .lifecycle
            #endif
        case .bulkMove:
            selectedTab = .vault
            #if CLAVIGER_WRITE_BUILD
            selectedItemIDs = model.fixtureEmptyRequested ? [] : [FaberRoute.SyntheticVault.githubID]
            showsBulkMoveSheet = true
            #endif
        case .importWizard:
            selectedTab = .vault
            emptyVaultImportPlan = FaberRoute.SyntheticVault.importPlan(empty: model.fixtureEmptyRequested)
        case .touchIDSetup, .attachmentProof, .confirm, .security:
            selectedTab = .vault
            if let target = model.fixtureTargetItem {
                selectedItem = target
                path = [target]
            }
        case .locked, .syncConflict, .autofill, .none:
            break
        }
    }
    #endif

    private func folderLabel(_ folders: [VaultFolder]) -> String {
        switch folderScope {
        case .all: L10n("nav.folders")
        case .unfiled: L10n("editor.no_folder")
        case .folder(let id): folders.first(where: { $0.id == id })?.name ?? L10n("nav.folders")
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
                        Label(L10n("setup.checklist.title"), systemImage: "sparkles")
                            .font(.subheadline.weight(.semibold))
                        Spacer()
                        Button(L10n("common.dismiss")) {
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
                                Text(L10n("setup.checklist.biometric_title_fmt", model.biometricLabel))
                                    .font(.subheadline.weight(.medium))
                                Text(L10n("setup.checklist.biometric_subtitle"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button(L10n("setup.checklist.set_up")) {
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
                                Text(L10n("setup.checklist.autofill_title"))
                                    .font(.subheadline.weight(.medium))
                                Text(L10n("setup.checklist.autofill_subtitle"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button(L10n("nav.settings")) {
                                openSystemAutoFillSettings()
                            }
                            .disabled(openingAutoFillSettings)
                            .accessibilityIdentifier("ChecklistAutoFillSettingsButton")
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

    @ViewBuilder
    private var pinUnlockSection: some View {
        Section {
            VStack(spacing: MobileMetrics.Spacing.lg) {
                HStack(spacing: MobileMetrics.Spacing.md) {
                    ForEach(0..<model.pinLength.rawValue, id: \.self) { index in
                        let filled = index < pinInput.count
                        let fillStyle = filled ? Color.accentColor : Color.secondary.opacity(MobileMetrics.Opacity.pinDotEmpty)
                        Circle()
                            .fill(fillStyle)
                            .frame(width: MobileMetrics.Control.pinDotSize, height: MobileMetrics.Control.pinDotSize)
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(L10n("auth.pin_entry_a11y"))
                .accessibilityValue(L10n("auth.pin_progress_fmt", pinInput.count, model.pinLength.rawValue))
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

                Button(L10n("auth.use_master_password")) {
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
    }

    @ViewBuilder
    private func onlineOrPasswordSignInSection(online: Bool, show2FA: Bool) -> some View {
        Section(online ? L10n("settings.account.section") : L10n("auth.master_password_title")) {
            if online, model.account == nil {
                Button {
                    startSetupQRScan()
                } label: {
                    Label(L10n("auth.scan_setup_qr"), systemImage: "qrcode.viewfinder")
                }
                .accessibilityIdentifier("ScanSetupQRButton")

                if let setupScanError {
                    Label(setupScanError, systemImage: "exclamationmark.circle")
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                TextField(L10n("auth.server_address"), text: $server, prompt: Text(verbatim: "https://claviger.pro"))
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .clavigerLTRData()
                    .accessibilityIdentifier("VaultServer")
                TextField(L10n("auth.email_address"), text: $email).keyboardType(.emailAddress)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .clavigerLTRData()
                    .accessibilityIdentifier("VaultEmail")
            }

            HStack(spacing: MobileMetrics.Spacing.none) {
                Group {
                    if showsSignInPassword { TextField(L10n("auth.master_password"), text: $password) }
                    else { SecureField(L10n("auth.master_password"), text: $password) }
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .clavigerLTRData()
                .accessibilityIdentifier("VaultPassword")

                MobileIconActionButton(
                    label: showsSignInPassword ? L10n("auth.hide_master_password") : L10n("auth.show_master_password"),
                    systemImage: showsSignInPassword ? "eye.slash" : "eye",
                    tint: .secondary
                ) {
                    showsSignInPassword.toggle()
                }

                if !online && model.biometricEnrolled {
                    MobileIconActionButton(
                        label: L10n("auth.unlock_with_biometric_fmt", model.biometricLabel),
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
                    SecureField(L10n("auth.authenticator_code"), text: $code)
                        .keyboardType(.numberPad)
                        .accessibilityIdentifier("VaultTwoFactorCode")
                } else {
                    Button(L10n("auth.have_authenticator_code")) {
                        showsTwoFactorField = true
                    }
                    .font(.subheadline)
                }
                Toggle(L10n("auth.enable_offline_unlock"), isOn: $remember)
            }
        }

        Section {
            #if CLAVIGER_FIXTURE_BUILD
            let canSubmit = model.fixtureRouteActive ? true : (!model.pending && !password.isEmpty
                && (!online || model.account != nil
                    || (!server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        && !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)))
            #else
            let canSubmit = !model.pending && !password.isEmpty
                && (!online || model.account != nil
                    || (!server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        && !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
            #endif
            Button {
                #if CLAVIGER_FIXTURE_BUILD
                if model.fixtureRouteActive {
                    model.completeFixtureUnlock()
                    return
                }
                #endif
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
                Text(online ? L10n("auth.sign_in") : L10n("auth.unlock"))
                    .font(.headline)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .accessibilityIdentifier("unlock-submit-button")
            .disabled(!canSubmit)
            .listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
        }

        if !online && model.pinEnrolled && unlockWithPasswordOverride {
            Section {
                Button(L10n("auth.use_quick_pin")) {
                    password = ""
                    showsSignInPassword = false
                    unlockWithPasswordOverride = false
                }
                .frame(maxWidth: .infinity, alignment: .center)
                .disabled(model.pending)
            }
        }
    }

    @ViewBuilder
    private var localOnboardingSection: some View {
        Section {
            Picker(L10n("auth.local.action"), selection: $localVaultAction) {
                ForEach(LocalVaultAction.allCases) { action in
                    Text(action.title).tag(action)
                }
            }
            .pickerStyle(.segmented)
            .listRowInsets(EdgeInsets())
            .listRowBackground(Color.clear)
        } footer: {
            Text(L10n("auth.local.description"))
        }

        if localVaultAction == .openExisting {
            savedLocalVaultsSection

            Section(L10n("auth.local.file_header")) {
                Button {
                    showsLocalFileImporter = true
                } label: {
                    HStack {
                        Label(selectedLocalVaultURL?.lastPathComponent ?? L10n("auth.local.choose_file"), systemImage: "folder")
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
                        Label(selectedKeyfileURL?.lastPathComponent ?? L10n("auth.local.optional_keyfile"), systemImage: "key.card")
                        Spacer()
                        if selectedKeyfileURL != nil {
                            Text(L10n("common.change"))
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
                    Button(L10n("auth.local.remove_keyfile"), role: .destructive) {
                        selectedKeyfileURL = nil
                    }
                    .font(.caption)
                }

                HStack {
                    Group {
                        if showsSignInPassword { TextField(L10n("auth.master_password"), text: $password) }
                        else { SecureField(L10n("auth.master_password"), text: $password) }
                    }
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("VaultPassword")
                    MobileIconActionButton(
                        label: showsSignInPassword ? L10n("auth.hide_master_password") : L10n("auth.show_master_password"),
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
                    Text(L10n("auth.local.open_local"))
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
            Section(L10n("auth.local.new_header")) {
                TextField(L10n("auth.local.vault_name"), text: $localVaultName, prompt: Text(verbatim: "vault-backup.dat"))
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("LocalVaultName")

                HStack {
                    Group {
                        if showsSignInPassword { TextField(L10n("auth.master_password"), text: $password) }
                        else { SecureField(L10n("auth.master_password"), text: $password) }
                    }
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("VaultPassword")
                    MobileIconActionButton(
                        label: showsSignInPassword ? L10n("auth.hide_master_password") : L10n("auth.show_master_password"),
                        systemImage: showsSignInPassword ? "eye.slash" : "eye"
                    ) {
                        showsSignInPassword.toggle()
                    }
                }

                Group {
                    if showsSignInPassword { TextField(L10n("auth.confirm_master_password"), text: $localConfirmPassword) }
                    else { SecureField(L10n("auth.confirm_master_password"), text: $localConfirmPassword) }
                }
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityIdentifier("ConfirmLocalVaultPassword")

                if !localConfirmPassword.isEmpty && localConfirmPassword != password {
                    Text(L10n("auth.passwords_mismatch"))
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
                    Text(L10n("auth.local.create_local"))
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
                    Text(online ? (showingLocalOnboarding ? L10n("auth.mode.local_vault") : L10n("auth.title.sign_in_claviger")) : L10n("auth.title.locked"))
                        .font(.title2.bold())
                    if let account = model.account {
                        let accountLabel = account.server.hasPrefix("local://")
                            ? L10n("auth.local.label_fmt", account.email)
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
                    Picker(L10n("auth.vault_source"), selection: $onboardingSource) {
                        ForEach(OnboardingSource.allCases) { source in
                            Text(source.title).tag(source)
                        }
                    }
                    .pickerStyle(.segmented)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                    .accessibilityIdentifier("OnboardingSourcePicker")
                }
            }

            if showingPINUnlock {
                pinUnlockSection
            } else if showingLocalOnboarding {
                localOnboardingSection
            } else {
                onlineOrPasswordSignInSection(online: online, show2FA: show2FA)
            }

            if model.account != nil {
                Section {
                    if !model.isLocalVault {
                        Button(online ? L10n("auth.unlock_offline") : L10n("auth.sign_in_online")) {
                            signInOnline.toggle()
                            unlockWithPasswordOverride = false
                        }
                        .disabled(model.pending)
                    }
                    Button(L10n("auth.remove_offline.button"), role: .destructive) { confirmRemoval = true }
                        .disabled(model.pending)
                } footer: {
                    if model.isLocalVault {
                        Text(L10n("auth.remove_offline.local_hint"))
                    }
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
            NavigationStack {
                MobileQRScannerSheet(
                    cameraDeniedKey: "auth.setup_qr.camera_denied",
                    cameraUnavailableKey: "auth.setup_qr.camera_unavailable",
                    onScan: { payload in
                        applySetupQR(payload)
                        showsSetupQRScanner = false
                    },
                    onFailure: { message in
                        setupScanError = message
                        showsSetupQRScanner = false
                    }
                )
                .ignoresSafeArea()
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n("common.cancel")) {
                            showsSetupQRScanner = false
                        }
                    }
                }
            }
        }
        .onAppear {
            if server.isEmpty && !lastServerURL.isEmpty { server = lastServerURL }
            if email.isEmpty && !lastEmail.isEmpty { email = lastEmail }
            refreshLocalVaultFiles()
            triggerMobileBiometricsIfReady(online: online)
        }
        .onChange(of: onboardingSource) {
            refreshLocalVaultFiles()
        }
        .onChange(of: localVaultAction) {
            refreshLocalVaultFiles()
        }
        .onChange(of: model.account?.server) {
            refreshLocalVaultFiles()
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
                refreshLocalVaultFiles()
                triggerMobileBiometricsIfReady(online: online)
            }
        }
    }

    private func startSetupQRScan() {
        setupScanError = nil
        guard DataScannerViewController.isSupported, DataScannerViewController.isAvailable else {
            setupScanError = L10n("auth.setup_qr.camera_unavailable")
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .denied, .restricted:
            setupScanError = L10n("auth.setup_qr.camera_denied")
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
        setupScanError = L10n("auth.setup_qr.invalid")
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

    @ViewBuilder
    private var savedLocalVaultsSection: some View {
        Section {
            if localVaultFiles.isEmpty {
                Text(L10n("auth.local.saved_empty"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(localVaultFiles) { entry in
                    savedLocalVaultRow(entry)
                }
            }
        } header: {
            Text(L10n("auth.local.saved_header"))
        } footer: {
            if !localVaultFiles.isEmpty {
                Text(L10n("auth.local.saved_footer"))
            }
        }
    }

    private func savedLocalVaultRow(_ entry: LocalVaultFileEntry) -> some View {
        let canOpen = entry.canOpen
        let isSelected = canOpen
            && selectedLocalVaultURL?.standardizedFileURL.resolvingSymlinksInPath().path
                == entry.url.standardizedFileURL.resolvingSymlinksInPath().path
        return HStack(spacing: MobileMetrics.Spacing.sm) {
            Button {
                selectedLocalVaultURL = entry.url
            } label: {
                HStack(spacing: MobileMetrics.Spacing.sm) {
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "doc.text")
                        .foregroundStyle(isSelected ? Color.accentColor : .secondary)
                    VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                        Text(entry.fileName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(canOpen ? .primary : .secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(canOpen
                             ? localVaultSubtitle(for: entry)
                             : L10n("auth.local.exceeds_limit_fmt", localVaultSubtitle(for: entry)))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer(minLength: MobileMetrics.Spacing.xs)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!canOpen)
            .accessibilityIdentifier("SavedLocalVaultRow_\(entry.fileName)")

            MobileIconActionButton(
                label: L10n("auth.local.delete_item_fmt", entry.fileName),
                systemImage: "trash",
                tint: .red
            ) {
                pendingDeleteLocalVault = entry
            }
            .disabled(model.pending)
            .accessibilityIdentifier("DeleteLocalVaultButton_\(entry.fileName)")
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            Button(role: .destructive) {
                pendingDeleteLocalVault = entry
            } label: {
                Label(L10n("common.delete"), systemImage: "trash")
            }
            .disabled(model.pending)
        }
        .contextMenu {
            Button(role: .destructive) {
                pendingDeleteLocalVault = entry
            } label: {
                Label(L10n("auth.local.delete_file_title"), systemImage: "trash")
            }
            .disabled(model.pending)
        }
    }

    private func localVaultSubtitle(for entry: LocalVaultFileEntry) -> String {
        formatLocalVaultFileSubtitle(for: entry)
    }
}

private func formatLocalVaultFileSubtitle(for entry: LocalVaultFileEntry) -> String {
    let sizeText = ByteCountFormatter.string(fromByteCount: entry.byteSize, countStyle: .file)
    if let modifiedAt = entry.modifiedAt {
        return "\(sizeText) · \(ClavigerL10n.formatDate(modifiedAt, dateStyle: .medium, timeStyle: .short))"
    }
    return sizeText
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
                    .accessibilityLabel(L10n("auth.unlock_with_biometric_fmt", biometricLabel))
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
                .accessibilityLabel(L10n("auth.pin_delete_digit"))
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
        .accessibilityLabel(L10n("auth.pin_digit_fmt", Int(digit) ?? 0))
    }
}

private struct DeleteLocalVaultAlert: ViewModifier {
    @Binding var entry: LocalVaultFileEntry?
    let onConfirm: (LocalVaultFileEntry) -> Void

    func body(content: Content) -> some View {
        content.alert(
            L10n("auth.local.delete_alert_title_fmt", entry?.fileName ?? L10n("auth.mode.local_vault")),
            isPresented: Binding(
                get: { entry != nil },
                set: { if !$0 { entry = nil } }
            ),
            presenting: entry
        ) { target in
            Button(L10n("auth.local.delete_file"), role: .destructive) {
                entry = nil
                onConfirm(target)
            }
            Button(L10n("common.cancel"), role: .cancel) {
                entry = nil
            }
        } message: { target in
            Text(L10n("auth.local.delete_alert_message_fmt", target.fileName))
        }
    }
}

private struct DeleteLocalVaultErrorAlert: ViewModifier {
    @Binding var error: String?

    func body(content: Content) -> some View {
        content.alert(
            L10n("auth.local.delete_error_title"),
            isPresented: Binding(
                get: { error != nil },
                set: { if !$0 { error = nil } }
            )
        ) {
            Button(L10n("common.ok"), role: .cancel) { error = nil }
        } message: {
            if let error {
                Text(error)
            }
        }
    }
}

private struct AutoFillGuidanceAlert: ViewModifier {
    @Binding var message: String?

    func body(content: Content) -> some View {
        content.alert(
            L10n("settings.autofill.section"),
            isPresented: Binding(
                get: { message != nil },
                set: { if !$0 { message = nil } }
            )
        ) {
            Button(L10n("common.ok"), role: .cancel) { message = nil }
        } message: {
            if let message {
                Text(message)
            }
        }
    }
}

private struct MobileSettingsSheet: View {
    let model: MobileSession
    @Binding var lockOnFold: Bool
    var isModal: Bool = true
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @State private var l10n = ClavigerLocalizationStore.shared
    @State private var openingAutoFillSettings = false
    @State private var autoFillGuidanceMessage: String?
    @State private var pickingEmptyVaultImportFile = false
    @State private var emptyVaultImportPlan: VaultImportPlan?
    @State private var emptyVaultImportDuplicateStrategy: VaultImportDuplicateStrategy = .skip
    @State private var emptyVaultImportCommitInProgress = false
    @State private var emptyVaultImportStatus: String?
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
    @State private var managedLocalVaultEntry: LocalVaultFileEntry?
    @State private var otherLocalVaultFiles: [LocalVaultFileEntry] = []
    @State private var pendingDeleteLocalVault: LocalVaultFileEntry?
    @State private var localVaultDeleteError: String?
    @State private var newFolderName = ""
    @State private var renamingFolder: VaultFolder?
    @State private var renameFolderText = ""
    @State private var deletingFolder: VaultFolder?
    @State private var folderStatus: String?

    @ViewBuilder
    private var pinUnlockSection: some View {
        Section(L10n("settings.pin.section")) {
            Picker(L10n("settings.pin.length"), selection: $pinLengthChoice) {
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
            Toggle(L10n("auth.unlock_with_pin"), isOn: Binding(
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
                Button(L10n("settings.pin.change")) {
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
    }

    @ViewBuilder
    private var securityAndClipboardSection: some View {
        Section(L10n("settings.security_clipboard.section")) {
            Picker(L10n("settings.autolock.section"), selection: Binding(
                get: { model.autoLockSeconds },
                set: { model.autoLockSeconds = $0 }
            )) {
                ForEach(AutoLockTimeout.allCases) { option in
                    Text(option.label).tag(option.rawValue)
                }
            }
            .accessibilityIdentifier("AutoLockTimeoutPicker")
            Picker(L10n("settings.clipboard.clear"), selection: Binding(
                get: { model.clipboardClearSeconds },
                set: { model.clipboardClearSeconds = $0 }
            )) {
                Text(L10n("settings.clipboard.15s")).tag(15)
                Text(L10n("settings.clipboard.30s")).tag(30)
                Text(L10n("settings.clipboard.60s")).tag(60)
                Text(L10n("settings.autolock.never")).tag(0)
            }
            Toggle(L10n("settings.autolock.fold"), isOn: $lockOnFold)
                .accessibilityIdentifier("LockOnFoldToggle")
        }
    }

    #if CLAVIGER_WRITE_BUILD
    @ViewBuilder
    private var foldersManagementSection: some View {
        if model.vault != nil {
            Section(L10n("nav.folders")) {
                HStack(spacing: MobileMetrics.Spacing.sm) {
                    TextField(L10n("settings.folders.new_placeholder"), text: $newFolderName)
                        .accessibilityIdentifier("MobileNewFolderField")
                        .onSubmit {
                            let trimmed = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !trimmed.isEmpty, !model.pending else { return }
                            newFolderName = ""
                            folderStatus = nil
                            Task {
                                do {
                                    try await model.createFolder(name: trimmed)
                                    folderStatus = L10n("vault.toast.folder_created")
                                } catch {
                                    folderStatus = error.localizedDescription
                                }
                            }
                        }
                    Button(L10n("common.create")) {
                        let trimmed = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty else { return }
                        newFolderName = ""
                        folderStatus = nil
                        Task {
                            do {
                                try await model.createFolder(name: trimmed)
                                folderStatus = L10n("vault.toast.folder_created")
                            } catch {
                                folderStatus = error.localizedDescription
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.pending || model.vault?.stale != false)
                    .accessibilityIdentifier("MobileCreateFolderButton")
                }
                let folders = model.vault?.folders ?? []
                let items = model.vault?.items ?? []
                if folders.isEmpty {
                    Text(L10n("settings.folders.empty"))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(folders) { folder in
                        let count = items.filter { $0.folderID == folder.id }.count
                        HStack {
                            Label(folder.name, systemImage: "folder")
                                .lineLimit(1)
                            Spacer()
                            Text("\(count)")
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                            Button {
                                renameFolderText = folder.name
                                renamingFolder = folder
                            } label: {
                                Image(systemName: "pencil")
                            }
                            .buttonStyle(.borderless)
                            .disabled(model.pending || model.vault?.stale != false)
                            .accessibilityLabel(L10n("settings.folders.rename_title"))
                            .accessibilityIdentifier("MobileRenameFolderButton")
                            Button(role: .destructive) {
                                deletingFolder = folder
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .disabled(model.pending || model.vault?.stale != false)
                            .accessibilityLabel(L10n("settings.folders.delete_title"))
                            .accessibilityIdentifier("MobileDeleteFolderButton")
                        }
                    }
                }
                if let folderStatus {
                    Text(folderStatus)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("MobileFolderStatus")
                }
            }
        }
    }
    #endif

    var body: some View {
        applyFolderAndPINAlerts(to: applyExportAlerts(to: settingsFormStack))
            .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
    }

    @ViewBuilder
    private var settingsFormStack: some View {
        NavigationStack {
            Form {
                if let account = model.account {
                    accountSection(account)
                }
                if !otherLocalVaultFiles.isEmpty {
                    otherLocalVaultFilesSection
                }
                Section {
                    HStack {
                        Label(L10n("settings.autofill.passwords_row"), systemImage: "key.viewfinder")
                        Spacer()
                        autoFillStatusLabel
                    }
                    .accessibilityIdentifier("SystemAutoFillStatusRow")
                    Button(L10n("settings.autofill.open_ios"), systemImage: "gear") {
                        openAutoFillSettings()
                    }
                    .disabled(openingAutoFillSettings)
                    .accessibilityIdentifier("OpenAutoFillSettingsButton")
                    if model.autofillEnabled != true {
                        Button(L10n("settings.autofill.recheck"), systemImage: "arrow.clockwise") {
                            Task { await model.refreshAutoFillStatus() }
                        }
                        .accessibilityIdentifier("RecheckAutoFillStatusButton")
                    }
                } header: {
                    Text(L10n("settings.autofill.section"))
                } footer: {
                    Text(localizedAutoFillSettingsFooter)
                }
                Section {
                    Picker(L10n("settings.language.picker"), selection: $l10n.language) {
                        ForEach(ClavigerLanguage.allCases) { option in
                            Text(option.displayName).tag(option)
                        }
                    }
                    .accessibilityIdentifier("LanguagePicker")
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        Button(L10n("settings.language.open_ios_settings"), systemImage: "globe") {
                            openURL(url)
                        }
                        .accessibilityIdentifier("OpenSystemLanguageSettingsButton")
                    }
                } header: {
                    Text(L10n("settings.language.section"))
                } footer: {
                    Text(L10n("settings.language.footer_ios"))
                }
                Section(L10n("settings.biometrics.section")) {
                    if model.biometricCanEnroll || model.biometricEnrolled {
                        Toggle(L10n("auth.unlock_with_biometric_fmt", model.biometricLabel), isOn: Binding(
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
                        LabeledContent(model.biometricLabel, value: L10n("settings.biometrics.unavailable_offline"))
                            .foregroundStyle(.secondary)
                    }
                    if let biometricError {
                        Text(biometricError)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                pinUnlockSection
                securityAndClipboardSection
                #if CLAVIGER_WRITE_BUILD
                foldersManagementSection
                #endif
                Section(L10n("settings.import_export.section")) {
                    Button(L10n("settings.import.button_ios"), systemImage: "square.and.arrow.down.on.square") {
                        importExportStatus = nil
                        pickingImportFile = true
                    }
                    .disabled(model.pending || model.vault == nil)
                    .accessibilityIdentifier("MobileImportVaultButton")

                    Button(L10n("settings.export.encrypted_button"), systemImage: "lock.doc") {
                        exportPasswordProof = ""
                        importExportStatus = nil
                        promptingEncryptedExport = true
                    }
                    .disabled(model.pending || model.vault == nil)
                    .accessibilityIdentifier("MobileExportEncryptedButton")

                    Button(L10n("settings.export.decrypted_button"), systemImage: "doc.plaintext") {
                        exportPasswordProof = ""
                        importExportStatus = nil
                        promptingDecryptedExport = true
                    }
                    .disabled(model.pending || model.vault == nil)
                    .accessibilityIdentifier("MobileExportDecryptedButton")

                    Button(L10n("settings.export.emergency_button"), systemImage: "doc.richtext") {
                        importExportStatus = nil
                        do {
                            let pdfData = try model.renderEmergencyKitPDFData()
                            pendingExportDocument = MobileVaultExportDocument(data: pdfData)
                            pendingExportContentType = .pdf
                            pendingExportFilename = "Claviger-Emergency-Kit.pdf"
                            presentingFileExporter = true
                            importExportStatus = L10n("settings.export.emergency_prepared")
                        } catch {
                            importExportStatus = L10n("settings.export.emergency_failed_fmt", error.localizedDescription)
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
                Section(L10n("settings.category.about")) {
                    LabeledContent(L10n("settings.about.version")) {
                        Text(ClavigerBuildInfo.version)
                            .monospacedDigit()
                    }
                    .accessibilityIdentifier("SettingsAboutVersion")
                    LabeledContent(L10n("settings.about.build")) {
                        Text(ClavigerBuildInfo.buildNumber)
                            .monospacedDigit()
                    }
                    .accessibilityIdentifier("SettingsAboutBuild")
                    if !ClavigerBuildInfo.gitSHA.isEmpty {
                        LabeledContent(L10n("settings.about.commit")) {
                            Text(ClavigerBuildInfo.gitSHA)
                                .font(.body.monospaced())
                        }
                        .accessibilityIdentifier("SettingsAboutCommit")
                    }
                    Button(
                        copiedVersion ? L10n("settings.about.copied_version") : L10n("settings.about.copy_version"),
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
                    LabeledContent(L10n("settings.about.author")) {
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
            .contentMargins(.bottom, 48, for: .scrollContent)
            .privacySensitive()
            .navigationTitle(L10n("nav.settings"))
            .navigationBarTitleDisplayMode(isModal ? .inline : .large)
            .toolbar {
                if isModal {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(L10n("common.done")) { dismiss() }
                    }
                }
            }
            .alert(L10n("auth.biometric.enable_title_fmt", model.biometricLabel), isPresented: $promptingBiometrics) {
                SecureField(L10n("auth.master_password"), text: $biometricPassword)
                Button(L10n("common.cancel"), role: .cancel) { biometricPassword = "" }
                Button(L10n("common.enable")) {
                    let input = biometricPassword
                    biometricPassword = ""
                    Task {
                        do { try await model.enrollBiometrics(password: input) }
                        catch { biometricError = error.localizedDescription }
                    }
                }
                .disabled(biometricPassword.isEmpty)
            } message: {
                Text(L10n("auth.biometric.enable_message_fmt", model.biometricLabel))
            }
            .onAppear {
                if model.pinEnrolled { pinLengthChoice = model.pinLength }
            }
            .onChange(of: scenePhase) {
                if scenePhase == .active {
                    Task { await model.refreshAutoFillStatus() }
                }
            }
            .fileImporter(
                isPresented: $pickingImportFile,
                allowedContentTypes: mobileImportAllowedContentTypes,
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
                        importExportStatus = L10n("import.failed_fmt", error.localizedDescription)
                    }
                case .failure(let error):
                    importExportStatus = L10n("import.open_file_failed_fmt", error.localizedDescription)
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
                                    importExportStatus = L10n("import.mobile_done_fmt", res.importedCount, res.createdFolderCount, res.skippedDuplicateCount)
                                } catch {
                                    importCommitInProgress = false
                                    importExportStatus = L10n("import.failed_fmt", error.localizedDescription)
                                }
                            }
                        }
                    )
                    .clavigerFixtureColorScheme(model.fixtureSheetColorScheme)
                }
            }
            .task {
                await model.refreshAutoFillStatus()
                await refreshSettingsLocalVaults()
            }
            .onChange(of: model.account?.server) {
                Task { await refreshSettingsLocalVaults() }
            }
            .onChange(of: importCommitInProgress) {
                if !importCommitInProgress {
                    Task { await refreshSettingsLocalVaults() }
                }
            }
            .modifier(DeleteLocalVaultAlert(entry: $pendingDeleteLocalVault) { target in
                Task {
                    let deletingCurrent = managedLocalVaultEntry?.id == target.id
                    do {
                        try await model.deleteLocalVaultFile(target)
                        await refreshSettingsLocalVaults()
                        if deletingCurrent && isModal {
                            dismiss()
                        }
                    } catch {
                        localVaultDeleteError = error.localizedDescription
                        await refreshSettingsLocalVaults()
                    }
                }
            })
            .modifier(DeleteLocalVaultErrorAlert(error: $localVaultDeleteError))
            .modifier(AutoFillGuidanceAlert(message: $autoFillGuidanceMessage))
        }
    }

    @ViewBuilder
    private func applyExportAlerts<V: View>(to view: V) -> some View {
        view
            .alert(L10n("settings.export.encrypted_title"), isPresented: $promptingEncryptedExport) {
                SecureField(L10n("auth.master_password"), text: $exportPasswordProof)
                Button(L10n("common.cancel"), role: .cancel) { exportPasswordProof = "" }
                Button(L10n("settings.export.encrypted_confirm_ios")) {
                    let proof = exportPasswordProof
                    exportPasswordProof = ""
                    Task {
                        do {
                            let (data, report) = try await model.buildEncryptedExportData(masterPasswordProof: proof)
                            pendingExportDocument = MobileVaultExportDocument(data: data)
                            pendingExportContentType = .data
                            pendingExportFilename = "claviger-vault-backup.claviger"
                            presentingFileExporter = true
                            importExportStatus = L10n("settings.export.prepared_encrypted_fmt", report.activeCount, report.folderCount)
                        } catch {
                            importExportStatus = L10n("settings.export.failed_fmt", error.localizedDescription)
                        }
                    }
                }
                .disabled(exportPasswordProof.isEmpty)
            } message: {
                Text(L10n("settings.export.encrypted_alert_ios"))
            }
            .alert(L10n("settings.export.decrypted_title"), isPresented: $promptingDecryptedExport) {
                SecureField(L10n("auth.master_password"), text: $exportPasswordProof)
                Button(L10n("common.cancel"), role: .cancel) { exportPasswordProof = "" }
                Button(L10n("settings.export.decrypted_confirm_ios"), role: .destructive) {
                    let proof = exportPasswordProof
                    exportPasswordProof = ""
                    Task {
                        do {
                            let (data, report) = try await model.buildDecryptedExportJSON(masterPasswordProof: proof)
                            pendingExportDocument = MobileVaultExportDocument(data: data)
                            pendingExportContentType = .json
                            pendingExportFilename = "claviger-vault-export.json"
                            presentingFileExporter = true
                            importExportStatus = L10n("settings.export.prepared_decrypted_fmt", report.activeCount, report.folderCount)
                        } catch {
                            importExportStatus = L10n("settings.export.failed_fmt", error.localizedDescription)
                        }
                    }
                }
                .disabled(exportPasswordProof.isEmpty)
            } message: {
                Text(L10n("settings.export.decrypted_alert_ios"))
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
                    importExportStatus = L10n("settings.export.exported_to_fmt", url.lastPathComponent)
                case .failure(let error):
                    importExportStatus = L10n("settings.export.canceled_failed_fmt", error.localizedDescription)
                }
            }
    }

    @ViewBuilder
    private func applyFolderAndPINAlerts<V: View>(to view: V) -> some View {
        #if CLAVIGER_WRITE_BUILD
        applyPINAlert(to: applyFolderAlerts(to: view))
        #else
        applyPINAlert(to: view)
        #endif
    }

    #if CLAVIGER_WRITE_BUILD
    @ViewBuilder
    private func applyFolderAlerts<V: View>(to view: V) -> some View {
        view
            .alert(L10n("settings.folders.rename_title"), isPresented: Binding(
                get: { renamingFolder != nil },
                set: { if !$0 { renamingFolder = nil } }
            )) {
                TextField(L10n("settings.folders.name_placeholder"), text: $renameFolderText)
                Button(L10n("common.rename")) {
                    guard let folder = renamingFolder else { return }
                    let trimmed = renameFolderText.trimmingCharacters(in: .whitespacesAndNewlines)
                    renamingFolder = nil
                    guard !trimmed.isEmpty else { return }
                    folderStatus = nil
                    Task {
                        do {
                            try await model.renameFolder(folder.id, name: trimmed)
                            folderStatus = L10n("vault.toast.folder_renamed")
                        } catch {
                            folderStatus = error.localizedDescription
                        }
                    }
                }
                .disabled(renameFolderText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button(L10n("common.cancel"), role: .cancel) { renamingFolder = nil }
            }
            .confirmationDialog(
                L10n("settings.folders.delete_confirm_fmt", deletingFolder?.name ?? ""),
                isPresented: Binding(
                    get: { deletingFolder != nil },
                    set: { if !$0 { deletingFolder = nil } }
                )
            ) {
                Button(L10n("settings.folders.delete_title"), role: .destructive) {
                    guard let folder = deletingFolder else { return }
                    deletingFolder = nil
                    folderStatus = nil
                    Task {
                        do {
                            try await model.deleteFolder(folder.id)
                            folderStatus = L10n("vault.toast.folder_deleted")
                        } catch {
                            folderStatus = error.localizedDescription
                        }
                    }
                }
                Button(L10n("common.cancel"), role: .cancel) { deletingFolder = nil }
            } message: {
                Text(L10n("settings.folders.delete_message"))
            }
    }
    #endif

    @ViewBuilder
    private func applyPINAlert<V: View>(to view: V) -> some View {
        view
            .alert(L10n("auth.set_pin_title_fmt", pinLengthChoice.rawValue), isPresented: $promptingPIN) {
                SecureField(L10n("auth.pin_field_fmt", pinLengthChoice.rawValue), text: $pinDraft)
                    .keyboardType(.numberPad)
                SecureField(L10n("auth.confirm_pin_fmt", pinLengthChoice.rawValue), text: $pinConfirmDraft)
                    .keyboardType(.numberPad)
                Button(L10n("common.cancel"), role: .cancel) {
                    pinDraft = ""
                    pinConfirmDraft = ""
                    if model.pinEnrolled { pinLengthChoice = model.pinLength }
                }
                Button(L10n("settings.pin.save")) {
                    let candidate = PINUnlockCrypto.filterDigits(pinDraft, length: pinLengthChoice)
                    let confirmed = PINUnlockCrypto.filterDigits(pinConfirmDraft, length: pinLengthChoice)
                    pinDraft = ""
                    pinConfirmDraft = ""
                    guard PINUnlockCrypto.canSavePIN(pin: candidate, confirm: confirmed, length: pinLengthChoice) else {
                        pinError = L10n("auth.pin_mismatch_exact_fmt", pinLengthChoice.rawValue)
                        return
                    }
                    Task {
                        do { try await model.enrollPIN(candidate, length: pinLengthChoice) }
                        catch { pinError = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription }
                    }
                }
                .disabled(!PINUnlockCrypto.canSavePIN(pin: pinDraft, confirm: pinConfirmDraft, length: pinLengthChoice))
            } message: {
                Text(L10n("auth.pin_setup_message_fmt", pinLengthChoice.rawValue))
            }
    }

    @ViewBuilder
    private func accountSection(_ account: LockedVault) -> some View {
        Section(model.isLocalVault ? L10n("auth.mode.local_vault") : L10n("settings.account_sync.section")) {
            if model.isLocalVault {
                LabeledContent(L10n("common.file"), value: managedLocalVaultEntry?.fileName ?? account.email)
                LabeledContent(L10n("vault.toolbar.sync"), value: L10n("auth.local.device_only"))
                    .foregroundStyle(.secondary)
                if let managedLocalVaultEntry {
                    Button(L10n("auth.local.delete_file_ellipsis"), role: .destructive) {
                        pendingDeleteLocalVault = managedLocalVaultEntry
                    }
                    .disabled(model.pending)
                    .accessibilityIdentifier("SettingsDeleteLocalVaultButton")
                }
            } else {
                LabeledContent(L10n("item.field.email"), value: account.email)
                LabeledContent(L10n("settings.account.server"), value: URL(string: account.server)?.host ?? account.server)
                if let lastSync = model.vault?.lastSync {
                    LabeledContent(L10n("settings.account.last_synced"), value: ClavigerL10n.formatDate(lastSync, dateStyle: .medium, timeStyle: .short))
                }
                Button(L10n("vault.toolbar.sync_now"), systemImage: "arrow.clockwise") {
                    Task { await model.sync() }
                }
                .disabled(model.pending)
            }
        }
    }

    @ViewBuilder
    private var otherLocalVaultFilesSection: some View {
        Section {
            ForEach(otherLocalVaultFiles) { entry in
                HStack(spacing: MobileMetrics.Spacing.sm) {
                    VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                        Text(entry.fileName)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(formatLocalVaultFileSubtitle(for: entry))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer(minLength: MobileMetrics.Spacing.xs)
                    MobileIconActionButton(
                        label: L10n("auth.local.delete_item_fmt", entry.fileName),
                        systemImage: "trash",
                        tint: .red
                    ) {
                        pendingDeleteLocalVault = entry
                    }
                    .disabled(model.pending)
                    .accessibilityIdentifier("SettingsDeleteOtherLocalVaultButton_\(entry.fileName)")
                }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    Button(role: .destructive) {
                        pendingDeleteLocalVault = entry
                    } label: {
                        Label(L10n("common.delete"), systemImage: "trash")
                    }
                    .disabled(model.pending)
                }
                .contextMenu {
                    Button(role: .destructive) {
                        pendingDeleteLocalVault = entry
                    } label: {
                        Label(L10n("auth.local.delete_file_title"), systemImage: "trash")
                    }
                    .disabled(model.pending)
                }
            }
        } header: {
            Text(L10n("auth.local.other_files_header"))
        } footer: {
            Text(L10n("auth.local.other_files_footer"))
        }
    }

    private func refreshSettingsLocalVaults() async {
        async let active = model.managedLocalVaultEntry(for: model.account)
        async let allFiles = model.listLocalVaultFiles()
        let activeEntry = await active
        let activePath = activeEntry?.url.standardizedFileURL.resolvingSymlinksInPath().path
        managedLocalVaultEntry = activeEntry
        otherLocalVaultFiles = (await allFiles).filter {
            $0.url.standardizedFileURL.resolvingSymlinksInPath().path != activePath
        }
    }

    @ViewBuilder
    private var autoFillStatusLabel: some View {
        if model.autofillEnabled == true {
            Label(L10n("common.enabled"), systemImage: "checkmark.circle.fill")
                .font(.subheadline)
                .foregroundStyle(.green)
        } else if model.autofillEnabled == false {
            Text(L10n("common.not_enabled"))
                .font(.subheadline)
                .foregroundStyle(.secondary)
        } else {
            Text(L10n("common.checking"))
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
    }

    private func openAutoFillSettings() {
        guard !openingAutoFillSettings else { return }
        openingAutoFillSettings = true
        Task {
            defer { openingAutoFillSettings = false }
            switch await model.openSystemAutoFillSettings() {
            case .openedCredentialProviderSettings:
                break
            case .openedAppSettingsFallback, .failed:
                if model.autofillEnabled != true {
                    autoFillGuidanceMessage = localizedAutoFillManualGuidance
                }
            }
        }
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
                                .clavigerLTRData()
                            MobileTOTPRingView(
                                remaining: remaining,
                                period: period,
                                size: MobileMetrics.TOTP.tabletopRingSize,
                                strokeWidth: MobileMetrics.TOTP.tabletopRingStroke
                            )
                            MobileIconActionButton(label: L10n("item.action.copy_otp"), systemImage: "doc.on.doc") {
                                model.copyToClipboard(code.code, label: L10n("item.field.otp"))
                            }
                        }
                        .padding(MobileMetrics.Spacing.md)
                        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: MobileMetrics.Radius.card))
                        .onTapGesture { model.copyToClipboard(code.code, label: L10n("item.field.otp")) }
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
                        .clavigerLTRData()
                        MobileIconActionButton(label: L10n("generator.copy_password"), systemImage: "doc.on.doc") {
                            model.copyToClipboard(revealedPassword, label: L10n("item.field.password"))
                        }
                    }
                    .padding(MobileMetrics.Spacing.md)
                    .background(.thinMaterial, in: RoundedRectangle(cornerRadius: MobileMetrics.Radius.card))
                    .onTapGesture { model.copyToClipboard(revealedPassword, label: L10n("item.field.password")) }
                } else {
                    Text("••••••••••••")
                        .font(.title3.monospaced())
                        .foregroundStyle(.secondary)
                }
            } else {
                ContentUnavailableView(L10n("tabletop.select_item"), systemImage: "rectangle.split.1x2")
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var bottomControlDeck: some View {
        VStack(spacing: MobileMetrics.Spacing.md) {
            TextField(L10n("tabletop.search_vault"), text: $query)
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
                Button(revealedPassword == nil ? L10n("common.reveal") : L10n("common.hide"), systemImage: revealedPassword == nil ? "eye" : "eye.slash") {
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

                Button(L10n("tabletop.exit_desk")) { onExitDeskDisplay() }
                    .buttonStyle(.bordered)
                    .frame(minHeight: FoldableLayout.actionTileMinHeight)

                Button(L10n("vault.toolbar.lock"), systemImage: "lock", action: onLock)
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
                                    Text(L10n("watchtower.score_line_fmt", report.score))
                                        .font(.headline)
                                        .monospacedDigit()
                                        .accessibilityIdentifier("HealthCount")
                                    Text("\(L10nPlural("watchtower.passwords_checked.count", count: report.passwordsChecked)) · \(L10nPlural("watchtower.findings.count", count: issueCount))")
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, MobileMetrics.Spacing.xs)
                            if model.vault?.stale == true {
                                Text(L10n("watchtower.stale_ios")).font(.caption).foregroundStyle(.secondary)
                            }
                        } else if failed {
                            Text(L10n("watchtower.failed.short")).foregroundStyle(.secondary)
                        } else {
                            ProgressView(L10n("watchtower.running"))
                        }
                        Text(L10n("watchtower.excluded_note"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Section(L10n("watchtower.hibp.section")) {
                        Button {
                            checkingBreaches = true
                            breachError = nil
                            Task {
                                do {
                                    breaches = try await model.checkWatchtowerBreaches()
                                } catch {
                                    breachError = L10n("watchtower.hibp.unreachable_ios")
                                }
                                checkingBreaches = false
                            }
                        } label: {
                            Label(checkingBreaches ? L10n("watchtower.hibp.checking") : L10n("watchtower.hibp.button"),
                                  systemImage: "shield.lefthalf.filled.badge.checkmark")
                        }
                        .disabled(checkingBreaches)
                        Text(L10n("watchtower.hibp.privacy_ios"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if let breachError {
                            Text(breachError).font(.caption).foregroundStyle(.red)
                        }
                        if let breaches {
                            if breaches.isEmpty {
                                Label(L10n("watchtower.hibp.none_ios"), systemImage: "checkmark.circle.fill")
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
                                            Text(L10nPlural("watchtower.breaches.short.count", count: entry.breachCount))
                                                .font(.caption)
                                                .foregroundStyle(.red)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let report {
                        findings(L10n("watchtower.category.reused"), items: report.reused)
                        findings(L10n("watchtower.category.weak"), items: report.weak)
                        findings(L10n("watchtower.category.short_ios_fmt", VaultHealthReport.shortPasswordThreshold), items: report.short)
                        findings(L10n("watchtower.category.http"), items: report.insecureHTTP.map(\.item))
                        findings(L10n("watchtower.category.cards"), items: report.expiringCards.map(\.item))
                        findings(L10n("watchtower.category.two_factor"), items: report.twoFactorEligible.map(\.item))
                    }
                }
            }
            .listStyle(.insetGrouped)
            .privacySensitive()
            .accessibilityIdentifier("HealthReport")
            .navigationTitle(L10n("nav.vault_health"))
            .navigationBarTitleDisplayMode(isModal ? .inline : .large)
            .toolbar {
                if isModal {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n("common.done")) { dismiss() }
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button(L10n("vault.toolbar.lock"), systemImage: "lock", action: lock)
                        .accessibilityIdentifier("HealthLock")
                }
            }
            .task(id: model.vault?.lastSync) {
                failed = false
                do { report = try await model.healthReport() }
                catch { if !Task.isCancelled { failed = true } }
            }
        }
    }

    private func findings(_ title: String, items: [ItemSummary]) -> some View {
        Section(title) {
            if items.isEmpty {
                Label(L10n("common.none_found"), systemImage: "checkmark.circle.fill")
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
            return MobileMetrics.Inset.compactDetailScrollBottom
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
                    Section(L10n("item.field.verification_code")) {
                        totpRow
                    }
                }

                if !websiteFields.isEmpty {
                    Section(L10n("item.section.websites")) {
                        ForEach(websiteFields) { field in
                            websiteFieldRow(field)
                        }
                    }
                }

                if !customFields.isEmpty {
                    Section(L10n("item.section.custom_fields")) {
                        ForEach(customFields) { field in
                            credentialFieldRow(field)
                        }
                    }
                }

                if let notesField {
                    Section(L10n("item.field.notes")) {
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
                        DisclosureGroup(L10n("item.section.password_history_fmt", detail.passwordHistory.count), isExpanded: $historyExpanded) {
                            ForEach(Array(detail.passwordHistory.enumerated()), id: \.offset) { _, entry in
                                MobilePasswordHistoryRow(entry: entry) { pwd in
                                    model.copyToClipboard(pwd, label: L10n("item.field.previous_password"))
                                }
                            }
                        }
                    }
                }

                MobileAttachments(detail: detail, model: model, writeState: $attachmentWriteState).id(item.id)

                if detail.creationDate != nil || detail.revisionDate != nil {
                    Section(L10n("item.info.section")) {
                        if let created = detail.creationDate {
                            timestampRow(L10n("item.info.created"), date: created)
                        }
                        if let modified = detail.revisionDate {
                            timestampRow(L10n("item.info.modified"), date: modified)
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
                    Button(L10n("common.edit"), systemImage: "pencil") {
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
                            Button(L10n("item.action.copy_field_fmt", secretField.localizedLabel), systemImage: "doc.on.doc") {
                                handleCopy(field: secretField)
                            }
                            Button(L10n("item.action.show_in_large_type"), systemImage: "textformat.size") {
                                handleLargeType(field: secretField)
                            }
                        } else if let firstField = detail?.fields.first {
                            Button(L10n("item.action.copy_field_fmt", firstField.localizedLabel), systemImage: "doc.on.doc") {
                                handleCopy(field: firstField)
                            }
                        }
                        if !liveSummary.reprompt {
                            Button(
                                liveSummary.favorite ? L10n("item.action.remove_favorite") : L10n("item.action.add_favorite"),
                                systemImage: liveSummary.favorite ? "star.slash" : "star"
                            ) {
                                Task { await model.toggleFavorite(for: liveSummary) }
                            }
                        }
                        Divider()
                        Button(L10n("common.archive"), systemImage: "archivebox") {
                            hide()
                            pendingLifecycleConfirm = .archive
                        }
                        Button(L10n("item.action.move_to_trash"), systemImage: "trash", role: .destructive) {
                            hide()
                            pendingLifecycleConfirm = .trash
                        }
                    } label: {
                        Label(L10n("item.action.manage"), systemImage: "ellipsis.circle")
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
            pendingLifecycleConfirm == .trash ? L10n("item.lifecycle.trash_title_fmt", liveSummary.name) : L10n("item.lifecycle.archive_title_fmt", liveSummary.name),
            isPresented: Binding(
                get: { pendingLifecycleConfirm != nil },
                set: { if !$0 { pendingLifecycleConfirm = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let action = pendingLifecycleConfirm {
                Button(action == .trash ? L10n("item.action.move_to_trash") : L10n("common.archive"), role: action == .trash ? .destructive : nil) {
                    pendingLifecycleConfirm = nil
                    lifecyclePassword = ""
                    pendingLifecycleProof = action
                }
            }
            Button(L10n("common.cancel"), role: .cancel) {
                pendingLifecycleConfirm = nil
            }
        } message: {
            Text(pendingLifecycleConfirm == .trash
                 ? L10n("item.lifecycle.trash_hint")
                 : L10n("item.lifecycle.archive_hint"))
        }
        .alert(
            pendingLifecycleProof == .trash ? L10n("item.lifecycle.confirm_trash") : L10n("item.lifecycle.confirm_archive"),
            isPresented: Binding(
                get: { pendingLifecycleProof != nil },
                set: { if !$0 { pendingLifecycleProof = nil; lifecyclePassword = "" } }
            )
        ) {
            SecureField(L10n("auth.master_password"), text: $lifecyclePassword)
                .accessibilityIdentifier("LifecycleProof")
            Button(L10n("common.cancel"), role: .cancel) {
                lifecyclePassword = ""
                pendingLifecycleProof = nil
            }
            Button(pendingLifecycleProof == .trash ? L10n("item.action.move_to_trash") : L10n("common.archive"),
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
            Text(L10n("editor.confirm_change_prompt"))
        }
        #endif
        .sheet(item: $largeTypePayload) { payload in
            MobileLargeTypeSheet(title: payload.title, value: payload.value) { copied in
                model.copyToClipboard(copied, label: payload.title)
            }
        }
        .alert(L10n("editor.verify_master_password"), isPresented: $provingField) {
            SecureField(L10n("auth.master_password"), text: $fieldProof).accessibilityIdentifier("RevealProof")
            Button(L10n("common.cancel"), role: .cancel) {
                fieldProof = ""
                pendingAction = nil
            }
            Button(L10n("editor.verify_password_button")) {
                let proof = fieldProof
                let action = pendingAction
                fieldProof = ""
                pendingAction = nil
                if let action { executeProtected(action, proof: proof) }
            }.disabled(fieldProof.isEmpty)
        }
        .onAppear {
            present = true
            #if CLAVIGER_FIXTURE_BUILD
            applyDetailFixtureRoute()
            #endif
        }
        #if CLAVIGER_FIXTURE_BUILD
        .onChange(of: model.fixtureRouteRequest) {
            applyDetailFixtureRoute()
        }
        #endif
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

    #if CLAVIGER_FIXTURE_BUILD
    private func applyDetailFixtureRoute() {
        guard model.fixtureRouteActive else { return }
        switch model.fixtureActiveRoute {
        case .itemEdit:
            #if CLAVIGER_WRITE_BUILD
            showingEditor = true
            #endif
        case .largeType:
            largeTypePayload = LargeTypePayload(
                title: L10n("item.field.password"),
                value: model.fixtureEmptyRequested ? "" : "gH9!kLm2#pQ7$zX4"
            )
        case .verification:
            pendingAction = .revealField("password")
            provingField = true
        default:
            break
        }
    }
    #endif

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
                            Label(L10n("item.badge.protected"), systemImage: "lock.shield.fill")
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
                    .accessibilityLabel(L10n("item.badge.favorite"))
                    .accessibilityValue(liveSummary.favorite ? L10n("item.badge.favorited") : L10n("item.badge.not_favorited"))
                    .accessibilityIdentifier("HeroFavoriteButton")
                } else if liveSummary.favorite {
                    Image(systemName: "star.fill")
                        .foregroundStyle(.yellow)
                        .accessibilityLabel(L10n("item.badge.favorite"))
                        .accessibilityValue(L10n("item.badge.favorited"))
                }
                #else
                if liveSummary.favorite {
                    Image(systemName: "star.fill")
                        .foregroundStyle(.yellow)
                        .accessibilityLabel(L10n("item.badge.favorite"))
                        .accessibilityValue(L10n("item.badge.favorited"))
                }
                #endif
            }
            .padding(.vertical, MobileMetrics.Spacing.xs)
        }
    }

    private var primarySectionTitle: String {
        switch liveSummary.kind {
        case .login: L10n("item.section.credentials")
        case .card: L10n("item.section.card_details")
        case .identity: L10n("item.kind.identity")
        case .note: L10n("item.section.details")
        case .sshKey: L10n("item.kind.ssh_key")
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
                    Text(field.localizedLabel)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Group {
                        if field.secret {
                            if let revealed {
                                ColorCodedSecretText(value: revealed)
                                    .clavigerLTRData()
                            } else {
                                Text("••••••••••••")
                                    .font(.body.monospaced())
                                    .foregroundStyle(.secondary)
                                    .clavigerLTRData()
                            }
                        } else if field.id == "notes", let noteValue = field.value, !noteValue.isEmpty {
                            MobileMarkdownNoteText(text: noteValue)
                        } else {
                            Text(field.value ?? L10n("item.badge.protected"))
                                .font(.body)
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                                .clavigerLTRData()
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
                            label: isRevealed ? L10n("item.action.hide_field_fmt", field.localizedLabel) : L10n("item.action.reveal_field_fmt", field.localizedLabel),
                            systemImage: isRevealed ? "eye.slash" : "eye",
                            tint: .secondary
                        ) {
                            handleRevealToggle(field: field)
                        }
                        .accessibilityIdentifier("RevealField.\(field.id)")
                        .disabled(model.pending || provingField)

                        MobileIconActionButton(
                            label: L10n("item.action.largetype_field_fmt", field.localizedLabel),
                            systemImage: "textformat.size",
                            tint: .secondary
                        ) {
                            handleLargeType(field: field)
                        }
                        .accessibilityIdentifier("LargeTypeField.\(field.id)")
                        .disabled(model.pending || provingField)
                    }

                    MobileIconActionButton(
                        label: L10n("item.action.copy_field_fmt", field.localizedLabel),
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
            Button(L10n("item.action.copy_field_fmt", field.localizedLabel), systemImage: "doc.on.doc") {
                handleCopy(field: field)
            }
            if field.secret {
                Button(isRevealed ? L10n("item.action.hide_field_fmt", field.localizedLabel) : L10n("item.action.reveal_field_fmt", field.localizedLabel),
                       systemImage: isRevealed ? "eye.slash" : "eye") {
                    handleRevealToggle(field: field)
                }
                Button(L10n("item.action.show_in_large_type"), systemImage: "textformat.size") {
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
                                .clavigerLTRData()
                            Image(systemName: "arrow.up.right")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .buttonStyle(.borderless)
                    .accessibilityIdentifier("VaultField.\(field.id)")
                } else {
                    Text(raw.isEmpty ? L10n("item.badge.protected") : raw)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("VaultField.\(field.id)")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            MobileIconActionButton(
                label: L10n("item.action.copy_field_fmt", field.localizedLabel),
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
            Text(revealed ?? L10n("item.badge.protected"))
                .font(.body)
                .foregroundStyle(revealed == nil ? .secondary : .primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityIdentifier("VaultField.notes")
                .contentShape(Rectangle())
                .onTapGesture { handleCopy(field: field) }

            MobileIconActionButton(
                label: L10n("item.action.copy_notes"),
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
                    Text(L10n("item.field.otp"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(code.map { formatTOTPCode($0.code) } ?? "••• •••")
                        .font(.system(size: MobileMetrics.Typography.detailTOTPSize, weight: .bold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(code == nil ? .secondary : .primary)
                        .clavigerLTRData()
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
                        MobileIconActionButton(label: L10n("item.action.reveal_otp"), systemImage: "eye", tint: .secondary) {
                            requestProtected(.revealTOTP)
                        }
                        .accessibilityIdentifier("RevealField.totp")
                        .disabled(model.pending || requestingCode || provingField)
                    }
                    MobileIconActionButton(
                        label: L10n("item.action.copy_otp"),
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

    private func timestampRow(_ label: String, date: Date) -> some View {
        LabeledContent(label) {
            Text(ClavigerL10n.formatDate(date, dateStyle: .medium, timeStyle: .short))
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
            model.copyToClipboard(revealed, label: field.localizedLabel)
            markCopied(field.id)
        } else if !field.secret, let value = field.value, !item.reprompt {
            model.copyToClipboard(value, label: field.localizedLabel)
            markCopied(field.id)
        } else if item.reprompt {
            requestProtected(.copyField(field.id, field.localizedLabel))
        } else {
            copyField(field.id, label: field.localizedLabel, proof: nil)
        }
    }

    private func handleLargeType(field: ItemField) {
        if let revealed = revealedFields[field.id] {
            largeTypePayload = LargeTypePayload(title: field.localizedLabel, value: revealed)
        } else if item.reprompt {
            requestProtected(.largeType(field.id, field.localizedLabel))
        } else {
            revealForLargeType(field.id, label: field.localizedLabel, proof: nil)
        }
    }

    private func handleCopyTOTP() {
        if let code {
            model.copyToClipboard(code.code, label: L10n("item.field.otp"))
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
        guard let raw = entry.lastUsedDate else { return L10n("item.field.previous_password") }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = iso.date(from: raw) ?? ISO8601DateFormatter().date(from: raw) {
            return ClavigerL10n.formatDate(date, dateStyle: .medium, timeStyle: .short)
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
                        .clavigerLTRData()
                } else {
                    Text("••••••••••••")
                        .font(.subheadline.monospaced())
                        .foregroundStyle(.secondary)
                        .clavigerLTRData()
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .onTapGesture { triggerCopy() }

            HStack(spacing: MobileMetrics.Spacing.none) {
                MobileIconActionButton(
                    label: revealed ? L10n("item.action.hide_prev_password") : L10n("item.action.reveal_prev_password"),
                    systemImage: revealed ? "eye.slash" : "eye",
                    tint: .secondary
                ) {
                    revealed.toggle()
                }
                MobileIconActionButton(
                    label: L10n("item.action.copy_prev_password"),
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
    private var canDiscardRecovery: Bool { model.vault != nil && !model.pending && transfer == nil }

    var body: some View {
        Group {
            if !detail.attachments.isEmpty || writeState != .unavailable || message != nil {
                Section(L10n("item.section.attachments")) {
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
                                    label: L10n("attachments.save_fmt", attachmentLabel(index, attachment)),
                                    systemImage: "arrow.down.circle"
                                ) {
                                    choose(.destination(.init(attachment: attachment, generation: model.attachmentGeneration)))
                                }
                                .accessibilityIdentifier("SaveAttachment.\(index)")
                                .disabled(!canAct)

                                if writeState == .available {
                                    MobileIconActionButton(
                                        label: L10n("attachments.remove_fmt", attachmentLabel(index, attachment)),
                                        systemImage: "trash",
                                        role: .destructive
                                    ) {
                                        verify(.remove(attachment.id), label: L10n("attachments.remove_title"))
                                    }
                                    .accessibilityIdentifier("RemoveAttachment.\(index)")
                                    .disabled(!canAct)
                                }
                            }
                        }
                        if writeState == .available {
                            Button(L10n("attachments.add_attachment"), systemImage: "paperclip.badge.plus") {
                                choose(.source(model.attachmentGeneration))
                            }
                            .accessibilityIdentifier("AddAttachment")
                            .disabled(!canAct)
                        } else if writeState == .pending {
                            Button(L10n("attachments.retry_change_ellipsis")) { verify(.retry, label: L10n("attachments.retry_change")) }
                                .accessibilityIdentifier("RetryAttachmentChange")
                                .disabled(!canAct)
                            Button(L10n("attachments.discard_recovery_ellipsis"), role: .destructive) { confirmDiscard = true }
                                .disabled(!canDiscardRecovery)
                        } else if writeState == .discardOnly {
                            Button(L10n("attachments.discard_recovery_ellipsis"), role: .destructive) { confirmDiscard = true }
                                .accessibilityIdentifier("DiscardAttachmentRecovery")
                                .disabled(!canDiscardRecovery)
                        }
                    }
                    if let message { Text(message).foregroundStyle(.secondary).accessibilityIdentifier("AttachmentStatus") }
                }
            }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: choice?.allowed ?? [.data],
                      allowsMultipleSelection: false, onCompletion: importResult)
        .confirmationDialog(L10n("attachments.discard_dialog_title"), isPresented: $confirmDiscard) {
            Button(L10n("attachments.discard_recovery"), role: .destructive, action: discardRecovery)
        } message: {
            Text(L10n("attachments.discard_dialog_message"))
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
                verify(.upload(url), label: L10n("attachments.upload_title"))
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
                    message = removed ? L10n("vault.toast.attachment_removed") : L10n("vault.toast.attachment_uploaded")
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
        guard canDiscardRecovery else { return }
        let generation = model.attachmentGeneration
        transfer = Task {
            defer { transfer = nil }
            do {
                try await model.discardAttachmentRecovery(requestedAt: generation)
                if !Task.isCancelled { message = L10n("vault.toast.attachment_recovery_discarded") }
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
                if !Task.isCancelled { message = L10n("vault.toast.attachment_saved") }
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
            SecureField(L10n("auth.master_password"), text: $password)
                .textFieldStyle(.roundedBorder)
                .accessibilityIdentifier("AttachmentWriteProof")
            HStack {
                Button(L10n("common.cancel"), action: cancel).buttonStyle(.borderless)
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
            Text(L10n("attachments.save_title")).font(.headline).accessibilityIdentifier("AttachmentConfirmation")
            TextField(L10n("attachments.file_name"), text: $name)
                .textFieldStyle(.roundedBorder)
            if requiresProof {
                SecureField(L10n("auth.master_password"), text: $password)
                    .textFieldStyle(.roundedBorder)
            }
            HStack {
                Button(L10n("common.cancel"), action: cancel).buttonStyle(.borderless)
                Spacer()
                Button(L10n("common.save")) {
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
    @Environment(\.openURL) private var openURL
    @State private var l10n = ClavigerLocalizationStore.shared
    let model: MobileSession
    @State private var kind = ItemKind.note
    @State private var name = ""
    @State private var notes = ""
    @State private var username = ""
    @State private var password = ""
    @State private var totp = ""
    @State private var showsPassword = false
    @State private var showsGenerator = false
    @State private var website = ""
    @State private var personal: [String: String] = [:]
    @State private var revealedPersonal: Set<String> = []
    @State private var createdItemID: UUID?
    @State private var needsSyncRefresh = false
    @State private var unconfirmedCreationBlocked = false
    @State private var reconciledOtherDraftBlocked = false
    @State private var confirmCloseCheck = false
    @State private var confirmResetHistory = false
    @State private var submittedDraftSnapshot: (name: String, notes: String, details: NewItemDetails?, totp: String?)?

    init(model: MobileSession, initialOTPAuth: OTPAuthPayload? = nil) {
        self.model = model
        if let initialOTPAuth {
            _kind = State(initialValue: .login)
            _name = State(initialValue: initialOTPAuth.suggestedName)
            _username = State(initialValue: initialOTPAuth.account ?? "")
            _totp = State(initialValue: initialOTPAuth.rawValue)
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(L10n("item.section.item")) {
                    Picker(L10n("common.type"), selection: $kind) {
                        ForEach([ItemKind.note, .login, .card, .identity], id: \.self) { type in
                            Text(type.label).tag(type)
                        }
                    }
                    .disabled(baseFieldsLocked)
                    .accessibilityIdentifier("CreateKind")
                    TextField(L10n("editor.item_title"), text: $name)
                        .disabled(baseFieldsLocked)
                        .accessibilityIdentifier("CreateTitle")
                }

                if kind == .login {
                    Section(L10n("item.section.credentials")) {
                        TextField(L10n("item.field.username"), text: $username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .disabled(baseFieldsLocked)
                            .accessibilityIdentifier("CreateUsername")
                        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.sm) {
                            HStack(spacing: MobileMetrics.Spacing.none) {
                                Group {
                                    if showsPassword { TextField(L10n("item.field.password"), text: $password) }
                                    else { SecureField(L10n("item.field.password"), text: $password) }
                                }
                                // This field edits a vault record and does not participate in Password AutoFill.
                                .textContentType(.init(rawValue: ""))
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .disabled(baseFieldsLocked)
                                .accessibilityIdentifier("CreatePassword")

                                MobileIconActionButton(
                                    label: showsPassword ? L10n("editor.hide_password") : L10n("editor.show_password"),
                                    systemImage: showsPassword ? "eye.slash" : "eye",
                                    tint: .secondary
                                ) {
                                    showsPassword.toggle()
                                }
                                .accessibilityIdentifier("ToggleCreatePassword")

                                MobileIconActionButton(
                                    label: L10n("editor.generate_password"),
                                    systemImage: "dice"
                                ) {
                                    showsGenerator = true
                                }
                                .disabled(baseFieldsLocked)
                                .accessibilityIdentifier("GenerateCreatePassword")
                            }
                            if !password.isEmpty {
                                MobilePasswordStrengthBar(password: password)
                            }
                        }
                    }

                    Section(L10n("item.section.website")) {
                        TextField(L10n("editor.website_placeholder"), text: $website)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .disabled(baseFieldsLocked)
                            .accessibilityIdentifier("CreateWebsite")
                    }

                    Section(L10n("otp.field.section")) {
                        #if CLAVIGER_FIXTURE_BUILD
                        MobileOTPFieldEditor(totp: $totp, startScanner: model.fixtureQRScannerOpen)
                            .disabled(needsSyncRefresh)
                        #else
                        MobileOTPFieldEditor(totp: $totp)
                            .disabled(needsSyncRefresh)
                        #endif
                    }
                }

                if let personalKind {
                    Section(kind == .card ? L10n("item.section.card_details") : L10n("item.section.identity_details")) {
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
                                .disabled(baseFieldsLocked)
                                .accessibilityIdentifier("CreatePersonal.\(field.id)")

                                if field.secret {
                                    let isShown = revealedPersonal.contains(field.id)
                                    MobileIconActionButton(
                                        label: isShown ? L10n("item.action.hide_field_fmt", field.label) : L10n("item.action.show_field_fmt", field.label),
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

                Section(L10n("item.field.notes")) {
                    TextField(L10n("item.field.note"), text: $notes, axis: .vertical)
                        .lineLimit(MobileMetrics.Control.notesMinLines...MobileMetrics.Control.notesMaxLines)
                        .disabled(baseFieldsLocked)
                        .accessibilityIdentifier("CreateNotes")
                }

                if unconfirmedCreationBlocked || reconciledOtherDraftBlocked || (createdItemID == nil && (model.vault?.itemCreation ?? .available) != .available) {
                    Section {
                        if reconciledOtherDraftBlocked {
                            if case .saved = model.vault?.itemCreation {
                                Label(L10n("vault.save_check.previous_saved"), systemImage: "checkmark.circle")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("common.continue")) {
                                    Task {
                                        await model.acknowledgeCreate()
                                        if model.vault?.itemCreation == .available {
                                            reconciledOtherDraftBlocked = false
                                        }
                                    }
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("AcknowledgeReconciledCreate")
                            } else if case .historyUnavailable = model.vault?.itemCreation {
                                Label(L10n("vault.save_check.history_unavailable"), systemImage: "exclamationmark.triangle")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("vault.toolbar.sync_now")) {
                                    Task {
                                        await model.sync()
                                        if model.vault?.itemCreation == .available {
                                            reconciledOtherDraftBlocked = false
                                        }
                                    }
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("SyncReconciledCreate")
                                Button(L10n("vault.save_check.reset_button")) {
                                    confirmResetHistory = true
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("ResetReconciledCreate")
                            } else {
                                Label(L10n("vault.save_check.unconfirmed_sync"), systemImage: "arrow.triangle.2.circlepath")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("vault.toolbar.sync_now")) {
                                    Task {
                                        await model.sync()
                                        if model.vault?.itemCreation == .available {
                                            reconciledOtherDraftBlocked = false
                                        }
                                    }
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("SyncReconciledCreate")
                                Button(L10n("vault.save_check.close_button")) {
                                    confirmCloseCheck = true
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("CloseReconciledCreate")
                            }
                        } else if unconfirmedCreationBlocked {
                            if case .historyUnavailable = model.vault?.itemCreation {
                                Label(L10n("vault.save_check.history_unavailable"), systemImage: "exclamationmark.triangle")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("vault.toolbar.sync_now")) {
                                    syncAndRetryPendingTOTP()
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("SyncAndRetryPendingTOTP")
                                Button(L10n("vault.save_check.reset_button")) {
                                    confirmResetHistory = true
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("ResetUnconfirmedCreate")
                            } else {
                                Label(L10n("vault.save_check.unconfirmed_sync"), systemImage: "arrow.triangle.2.circlepath")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("vault.toolbar.sync_now")) {
                                    syncAndRetryPendingTOTP()
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("SyncAndRetryPendingTOTP")
                                Button(L10n("vault.save_check.close_button")) {
                                    confirmCloseCheck = true
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("CloseUnconfirmedCreate")
                            }
                        } else if let creationState = model.vault?.itemCreation, creationState != .available {
                            switch creationState {
                            case .saved:
                                Label(L10n("vault.save_check.previous_saved"), systemImage: "checkmark.circle")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("common.continue")) {
                                    Task { await model.acknowledgeCreate() }
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("AcknowledgeReconciledCreate")
                            case .historyUnavailable:
                                Label(L10n("vault.save_check.history_unavailable"), systemImage: "exclamationmark.triangle")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("vault.toolbar.sync_now")) {
                                    Task { await model.sync() }
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("SyncBeforeCreate")
                                Button(L10n("vault.save_check.reset_button")) {
                                    confirmResetHistory = true
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("ResetReconciledCreate")
                            case .uncertain:
                                Label(L10n("vault.save_check.unconfirmed_sync"), systemImage: "arrow.triangle.2.circlepath")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("vault.toolbar.sync_now")) {
                                    Task { await model.sync() }
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("SyncBeforeCreate")
                                Button(L10n("vault.save_check.close_button")) {
                                    confirmCloseCheck = true
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("CloseReconciledCreate")
                            case .unavailable:
                                Label(L10n("vault.status.offline_refresh_hint"), systemImage: "arrow.triangle.2.circlepath")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button(L10n("vault.toolbar.sync_now")) {
                                    Task { await model.sync() }
                                }
                                .disabled(model.pending)
                                .accessibilityIdentifier("SyncBeforeCreate")
                            case .available:
                                EmptyView()
                            }
                        }
                    }
                }

                if let alert = model.alert {
                    Section {
                        Label(alert, systemImage: "exclamationmark.circle")
                            .font(.subheadline)
                            .foregroundStyle(.red)
                    }
                }
            }
            .privacySensitive()
            .disabled(model.pending)
            .navigationTitle(L10n("item.action.new"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel"), role: .cancel) { dismiss() }.disabled(model.pending)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n("common.save")) {
                        let draft = (name, notes, details, kind == .login ? totp : nil)
                        let existingID = createdItemID
                        let syncFirst = needsSyncRefresh
                        if existingID == nil {
                            submittedDraftSnapshot = draft
                        }
                        Task {
                            switch await model.createItemOutcome(
                                name: draft.0,
                                notes: draft.1,
                                details: draft.2,
                                totp: draft.3,
                                existingCreatedID: existingID,
                                needsSyncRefresh: syncFirst
                            ) {
                            case .completed:
                                submittedDraftSnapshot = nil
                                dismiss()
                            case .partialFailure(let savedID, let syncNeeded):
                                submittedDraftSnapshot = nil
                                createdItemID = savedID
                                needsSyncRefresh = syncNeeded
                            case .unconfirmedWithPendingTOTP:
                                unconfirmedCreationBlocked = true
                            case .reconciledOtherDraft:
                                submittedDraftSnapshot = nil
                                reconciledOtherDraftBlocked = true
                            case .failed:
                                break
                            }
                        }
                    }
                    .disabled(!canSave)
                    .accessibilityIdentifier("SaveNewItem")
                }
            }
            .sheet(isPresented: $showsGenerator) {
                MobileGeneratorView(
                    onCopy: { model.copyToClipboard($0, label: L10n("item.field.password")) },
                    onUse: { generated in password = generated }
                )
            }
            .alert(L10n("vault.save_check.close_title"), isPresented: $confirmCloseCheck) {
                Button(L10n("vault.save_check.keep_checking"), role: .cancel) {}
                Button(L10n("vault.save_check.close_button")) {
                    Task {
                        await model.acknowledgeCreate(closeUnconfirmed: true)
                        if model.vault?.itemCreation == .available {
                            reconciledOtherDraftBlocked = false
                            unconfirmedCreationBlocked = false
                            submittedDraftSnapshot = nil
                        }
                    }
                }
            } message: {
                Text(L10n("vault.save_check.close_message"))
            }
            .alert(L10n("vault.save_check.reset_title"), isPresented: $confirmResetHistory) {
                Button(L10n("common.cancel"), role: .cancel) {}
                Button(L10n("vault.save_check.reset_button")) {
                    Task {
                        await model.acknowledgeCreate(resetHistory: true)
                        if model.vault?.itemCreation == .available {
                            reconciledOtherDraftBlocked = false
                            unconfirmedCreationBlocked = false
                            submittedDraftSnapshot = nil
                        }
                    }
                }
            } message: {
                Text(L10n("vault.save_check.reset_message"))
            }
        }
        .overlay {
            if scenePhase != .active {
                Rectangle().fill(.background).ignoresSafeArea().accessibilityHidden(true)
            }
        }
        .interactiveDismissDisabled(model.pending)
        .onAppear {
            #if CLAVIGER_FIXTURE_BUILD
            if model.fixtureQRScannerOpen {
                kind = .login
            }
            #endif
        }
        .onChange(of: kind) {
            username = ""
            password = ""
            totp = ""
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
        if kind == .login {
            let hasTOTP = !totp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            return .login(NewLogin(username: username, password: password, website: website, hasTOTP: hasTOTP))
        }
        return personalKind.map { .personal(NewPersonalDetails(kind: $0, fields: personal)) }
    }

    private var baseFieldsLocked: Bool { createdItemID != nil || unconfirmedCreationBlocked }

    private func syncAndRetryPendingTOTP() {
        let currentTOTP = kind == .login ? totp : nil
        let verifyDraft = submittedDraftSnapshot ?? (name, notes, details, currentTOTP)
        let syncFirst = needsSyncRefresh
        Task {
            await model.sync()
            guard let vault = model.vault else { return }
            switch vault.itemCreation {
            case .saved:
                if let savedID = await model.verifySavedDraft(
                    name: verifyDraft.name,
                    notes: verifyDraft.notes,
                    details: verifyDraft.details,
                    totp: verifyDraft.totp
                ), (model.vault ?? vault).items.contains(where: { $0.id == savedID }) {
                    submittedDraftSnapshot = nil
                    createdItemID = savedID
                    unconfirmedCreationBlocked = false
                    switch await model.createItemOutcome(
                        name: name,
                        notes: notes,
                        details: details,
                        totp: currentTOTP,
                        existingCreatedID: savedID,
                        needsSyncRefresh: syncFirst
                    ) {
                    case .completed:
                        await model.acknowledgeCreate()
                        dismiss()
                    case .partialFailure(let confirmedID, let syncNeeded):
                        createdItemID = confirmedID
                        needsSyncRefresh = syncNeeded
                    case .unconfirmedWithPendingTOTP:
                        unconfirmedCreationBlocked = true
                    case .reconciledOtherDraft:
                        submittedDraftSnapshot = nil
                        reconciledOtherDraftBlocked = true
                    case .failed:
                        break
                    }
                } else {
                    submittedDraftSnapshot = nil
                    unconfirmedCreationBlocked = false
                    reconciledOtherDraftBlocked = true
                }
            case .available:
                submittedDraftSnapshot = nil
                unconfirmedCreationBlocked = false
            case .uncertain, .historyUnavailable, .unavailable:
                unconfirmedCreationBlocked = true
            }
        }
    }

    private var canSave: Bool {
        guard !unconfirmedCreationBlocked, !reconciledOtherDraftBlocked else { return false }
        if createdItemID != nil {
            return !model.pending && (needsSyncRefresh || !totp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        return !model.pending && model.vault?.itemCreation == .available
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
    @State private var permanentDeleteTarget: InactiveVaultItem?
    @State private var confirmEmptyTrash = false

    private var trashedItems: [InactiveVaultItem] {
        model.vault?.inactive.filter { $0.state == .trash } ?? []
    }

    var body: some View {
        NavigationStack {
            Form {
                if let pendingAction {
                    Section(pendingAction.name) {
                        SecureField(L10n("auth.master_password"), text: $password)
                            .accessibilityIdentifier("LifecycleProof")
                        Button(pendingAction.title) { Task { await submit(pendingAction) } }
                            .accessibilityIdentifier("ConfirmLifecycle")
                            .disabled(password.isEmpty || model.pending)
                    }
                } else {
                    section(L10n("nav.archive"), state: .archived)
                    section(L10n("nav.trash"), state: .trash)
                }
                if let message {
                    Text(message).accessibilityIdentifier("LifecycleStatus")
                }
            }
            .privacySensitive()
            .navigationTitle(L10n("nav.archive_and_trash"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(pendingAction == nil ? L10n("common.done") : L10n("common.cancel")) {
                        if pendingAction == nil { dismiss() }
                        else { pendingAction = nil; password = ""; message = nil }
                    }.disabled(model.pending)
                }
            }
        }
        .interactiveDismissDisabled(model.pending)
        .onChange(of: model.vault == nil) { if model.vault == nil { dismiss() } }
        .onChange(of: model.vault?.inactive) { _, _ in
            if let pending = pendingAction, !isActionStillValid(pending) {
                pendingAction = nil
                password = ""
            }
            if let target = permanentDeleteTarget, !trashedItems.contains(where: { $0.id == target.id }) {
                permanentDeleteTarget = nil
            }
        }
        .onDisappear { password = "" }
        .confirmationDialog(
            L10n("item.delete_perm.title_fmt", permanentDeleteTarget?.name ?? ""),
            isPresented: Binding(
                get: { permanentDeleteTarget != nil },
                set: { if !$0 { permanentDeleteTarget = nil } }
            )
        ) {
            Button(L10n("item.action.delete_permanently"), role: .destructive) {
                guard let target = permanentDeleteTarget else { return }
                permanentDeleteTarget = nil
                Task {
                    do {
                        try await model.permanentDelete(target.id)
                        message = L10n("vault.toast.item_deleted")
                    } catch {
                        message = error.localizedDescription
                    }
                }
            }
            Button(L10n("common.cancel"), role: .cancel) { permanentDeleteTarget = nil }
        } message: {
            Text(L10n("item.delete_perm.message"))
        }
        .confirmationDialog(L10n("item.trash.empty.title"), isPresented: $confirmEmptyTrash) {
            let totalTrashCount = trashedItems.count
            Button(L10n("item.trash.empty.button_fmt", totalTrashCount), role: .destructive) {
                Task {
                    do {
                        try await model.emptyTrash()
                        message = L10n("vault.toast.trash_emptied")
                    } catch {
                        message = error.localizedDescription
                    }
                }
            }
            Button(L10n("common.cancel"), role: .cancel) {}
        } message: {
            Text(L10nPlural("trash.empty_confirm.message.count", count: trashedItems.count))
        }
    }

    private func section(_ title: String, state: ItemLifecycleState) -> some View {
        Section(title) {
            let items = model.vault?.inactive.filter { $0.state == state } ?? []
            if items.isEmpty { Text(L10n("common.empty")).foregroundStyle(.secondary) }
            if state == .trash && !items.isEmpty && model.isLocalVault {
                Button(L10n("item.trash.empty.button_fmt", items.count), systemImage: "trash.slash", role: .destructive) {
                    confirmEmptyTrash = true
                }
                .disabled(model.pending || model.vault?.stale != false)
                .accessibilityIdentifier("EmptyTrashButton")
            }
            ForEach(items) { item in
                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
                    Text(item.name)
                    if state == .trash {
                        HStack(spacing: MobileMetrics.Spacing.lg) {
                            action(item.id, item.name, .restore, L10n("common.restore"))
                            if model.isLocalVault {
                                Button(L10n("item.action.delete_permanently"), role: .destructive) {
                                    permanentDeleteTarget = item
                                    message = nil
                                }
                                .buttonStyle(.borderless)
                                .disabled(model.pending || model.vault?.stale != false)
                                .accessibilityIdentifier("PermanentDeleteItemButton")
                            }
                        }
                    } else {
                        HStack(spacing: MobileMetrics.Spacing.lg) {
                            action(item.id, item.name, .unarchive, L10n("common.unarchive"))
                            action(item.id, item.name, .trash, L10n("item.action.move_to_trash"))
                        }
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

    private func isActionStillValid(_ pending: PendingAction) -> Bool {
        switch pending.action {
        case .restore:
            model.vault?.inactive.contains(where: { $0.id == pending.id && $0.state == .trash }) == true
        case .unarchive, .trash:
            model.vault?.inactive.contains(where: { $0.id == pending.id && $0.state == .archived }) == true
        case .archive:
            model.vault?.items.contains(where: { $0.id == pending.id }) == true
        }
    }

    private func submit(_ action: PendingAction) async {
        let proof = password
        password = ""
        do {
            try await model.changeLifecycle(action.id, action: action.action, password: proof)
            pendingAction = nil
            message = L10n("editor.item_updated")
        } catch {
            message = error.localizedDescription
            if !isActionStillValid(action) {
                pendingAction = nil
                password = ""
            }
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
                    Section(L10n("item.section.item")) {
                        TextField(L10n("common.name"), text: $name)
                            .accessibilityIdentifier("EditName")
                        if let metadata = draft.metadata {
                            Picker(L10n("editor.folder"), selection: $folderID) {
                                Text(L10n("editor.no_folder")).tag(nil as UUID?)
                                ForEach(metadata.folders) { folder in
                                    Text(folder.name).tag(Optional(folder.id))
                                }
                            }
                            .accessibilityIdentifier("EditFolder")
                            Toggle(L10n("item.badge.favorite"), isOn: $favorite)
                                .accessibilityIdentifier("EditFavorite")
                        }
                        Toggle(L10n("item.reprompt.toggle_short"), isOn: $reprompt)
                    }

                    if draft.kind == .login {
                        Section(L10n("item.section.credentials")) {
                            TextField(L10n("item.field.username"), text: $username)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .accessibilityIdentifier("EditUsername")

                            if draft.passwordChangeNeedsProof != nil {
                                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.sm) {
                                    HStack(spacing: MobileMetrics.Spacing.none) {
                                        Group {
                                            if showsReplacement { TextField(L10n("editor.new_password"), text: $replacement) }
                                            else { SecureField(L10n("editor.new_password"), text: $replacement) }
                                        }
                                        .textContentType(.init(rawValue: ""))
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        .accessibilityIdentifier("EditNewPassword")

                                        MobileIconActionButton(
                                            label: showsReplacement ? L10n("editor.hide_new_password") : L10n("editor.show_new_password"),
                                            systemImage: showsReplacement ? "eye.slash" : "eye",
                                            tint: .secondary
                                        ) {
                                            showsReplacement.toggle()
                                        }

                                        MobileIconActionButton(
                                            label: L10n("editor.generate_password"),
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
                                    SecureField(L10n("auth.master_password"), text: $proof)
                                        .accessibilityIdentifier("EditProof")
                                }
                            }
                        }

                        Section(L10n("otp.field.section")) {
                            MobileOTPFieldEditor(totp: $totp)
                        }

                        Section(L10n("item.section.websites")) {
                            ForEach($uris) { $entry in
                                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
                                    HStack {
                                        TextField("", text: $entry.uri, prompt: Text(verbatim: "https://example.com"))
                                            .keyboardType(.URL)
                                            .textInputAutocapitalization(.never)
                                            .autocorrectionDisabled()
                                            .clavigerLTRData()
                                        MobileIconActionButton(label: L10n("editor.remove_website"), systemImage: "minus.circle.fill", role: .destructive) {
                                            uris.removeAll { $0.id == entry.id }
                                        }
                                    }
                                    Picker(L10n("uri.match.label"), selection: $entry.match) {
                                        Text(L10n("uri.match.ios.default")).tag(nil as Int?)
                                        Text(L10n("uri.match.ios.base_domain")).tag(Optional(0))
                                        Text(L10n("uri.match.ios.host")).tag(Optional(1))
                                        Text(L10n("uri.match.ios.starts_with")).tag(Optional(2))
                                        Text(L10n("uri.match.ios.exact")).tag(Optional(3))
                                        Text(L10n("uri.match.ios.regex")).tag(Optional(4))
                                        Text(L10n("uri.match.ios.never")).tag(Optional(5))
                                    }
                                    .font(.caption)
                                }
                            }
                            Button(L10n("editor.add_website"), systemImage: "plus.circle") {
                                uris.append(EditableURI(uri: ""))
                            }
                        }
                    } else if draft.kind == .card {
                        Section(L10n("item.section.card_details")) {
                            personalFieldsEditor(inputs: NewPersonalDetails.Kind.card.inputs, storage: $cardFields, isCard: true)
                        }
                    } else if draft.kind == .identity {
                        Section(L10n("item.section.identity_details")) {
                            personalFieldsEditor(inputs: NewPersonalDetails.Kind.identity.inputs, storage: $identityFields, isCard: false)
                        }
                    }

                    Section(L10n("item.field.notes")) {
                        TextField(L10n("item.field.notes"), text: $notes, axis: .vertical)
                            .lineLimit(MobileMetrics.Control.notesMinLines...MobileMetrics.Control.notesMaxLines)
                            .accessibilityIdentifier("EditNotes")
                        if !notes.isEmpty {
                            Button(L10n("item.action.clear_notes"), role: .destructive) { notes = "" }
                                .disabled(model.pending || attemptedSave)
                        }
                    }

                    Section(L10n("item.section.custom_fields")) {
                        ForEach($customFields) { $field in
                            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
                                HStack {
                                    TextField(L10n("editor.field.name_placeholder"), text: $field.name)
                                    MobileIconActionButton(label: L10n("editor.field.remove"), systemImage: "minus.circle.fill", role: .destructive) {
                                        customFields.removeAll { $0.id == field.id }
                                    }
                                }
                                Picker(L10n("common.type"), selection: $field.type) {
                                    Text(L10n("editor.field.text")).tag(0)
                                    Text(L10n("editor.field.hidden")).tag(1)
                                    Text(L10n("editor.field.boolean")).tag(2)
                                    if !EditableCustomField.linkedFieldOptions(for: draft.kind).isEmpty {
                                        Text(L10n("editor.field.linked")).tag(3)
                                    }
                                }
                                .font(.caption)
                                if field.type == 2 {
                                    Toggle(L10n("common.checked"), isOn: Binding(
                                        get: { field.value.lowercased() == "true" },
                                        set: { field.value = $0 ? "true" : "false" }
                                    ))
                                } else if field.type == 3 {
                                    let options = EditableCustomField.linkedFieldOptions(for: draft.kind)
                                    Picker(L10n("editor.field.linked_field"), selection: $field.linkedId) {
                                        ForEach(options, id: \.id) { opt in
                                            Text(opt.label).tag(Optional(opt.id))
                                        }
                                    }
                                } else if field.type == 1 {
                                    SecureField(L10n("common.value"), text: $field.value)
                                } else {
                                    TextField(L10n("common.value"), text: $field.value)
                                }
                            }
                        }
                        Button(L10n("editor.field.add"), systemImage: "plus.circle") {
                            customFields.append(EditableCustomField(name: "", value: ""))
                        }
                    }
                } else if item.reprompt || needsProof {
                    Section(L10n("editor.verify_master_password")) {
                        SecureField(L10n("auth.master_password"), text: $proof)
                            .accessibilityIdentifier("EditProof")
                        Button(L10n("editor.verify_password_button")) {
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
            .privacySensitive()
            .navigationTitle(L10n("item.action.edit"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel"), action: { dismiss() }).disabled(model.pending)
                }
                if let draft {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(L10n("common.save")) { Task { await save() } }
                            .disabled(model.pending || attemptedSave || pendingChanges(for: draft) == nil)
                    }
                }
            }
            .sheet(isPresented: $showsGenerator) {
                MobileGeneratorView(
                    onCopy: { model.copyToClipboard($0, label: L10n("item.field.password")) },
                    onUse: { generated in replacement = generated }
                )
            }
        }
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
                        label: isShown ? L10n("item.action.hide_field_fmt", field.label) : L10n("item.action.show_field_fmt", field.label),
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
#endif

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
                Section(L10n("import.summary")) {
                    LabeledContent(L10n("import.source"), value: plan.format.displayName)
                    LabeledContent(L10n("common.file"), value: plan.fileName)
                    LabeledContent(L10n("import.stat.total")) {
                        Text("\(plan.totalCount)").monospacedDigit()
                    }
                    LabeledContent(L10n("nav.logins")) {
                        Text("\(plan.loginCount)").monospacedDigit()
                    }
                    if plan.noteCount > 0 {
                        LabeledContent(L10n("nav.secure_notes")) { Text("\(plan.noteCount)").monospacedDigit() }
                    }
                    if plan.cardCount > 0 {
                        LabeledContent(L10n("nav.cards")) { Text("\(plan.cardCount)").monospacedDigit() }
                    }
                    if plan.identityCount > 0 {
                        LabeledContent(L10n("nav.identities")) { Text("\(plan.identityCount)").monospacedDigit() }
                    }
                    if plan.sshKeyCount > 0 {
                        LabeledContent(L10n("nav.ssh_keys")) { Text("\(plan.sshKeyCount)").monospacedDigit() }
                    }
                    LabeledContent(L10n("nav.folders")) {
                        Text("\(plan.folders.count)").monospacedDigit()
                    }
                }

                if plan.duplicateCount > 0 {
                    Section(L10n("import.duplicates_count_fmt", plan.duplicateCount)) {
                        Picker(L10n("import.when_matching"), selection: $duplicateStrategy) {
                            ForEach(VaultImportDuplicateStrategy.allCases) { option in
                                Text(option.displayName).tag(option)
                            }
                        }
                        .pickerStyle(.segmented)
                    }
                }

                if !plan.warnings.isEmpty {
                    Section(L10n("import.warnings_count_fmt", plan.warnings.count)) {
                        ForEach(plan.warnings.prefix(20)) { warning in
                            Text(warning.row.map { L10n("import.warning_row_fmt", $0, warning.itemName, warning.message) } ?? "\(warning.itemName): \(warning.message)")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section(L10n("import.preview_to_import_fmt", plan.itemsToImport(strategy: duplicateStrategy).count)) {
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
            .navigationTitle(L10n("import.preview_title"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel"), action: onCancel)
                        .disabled(importing)
                }
                ToolbarItem(placement: .confirmationAction) {
                    let count = plan.itemsToImport(strategy: duplicateStrategy).count
                    Button(importing ? L10n("import.importing") : L10n("import.button_count_fmt", count), action: onCommit)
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
                Picker(L10n("markdown.note_mode"), selection: $showRaw) {
                    Text(L10n("markdown.preview")).tag(false)
                    Text(L10n("markdown.raw")).tag(true)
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

#if CLAVIGER_FIXTURE_BUILD
private struct MobileFixtureSyncConflictView: View {
    let model: MobileSession
    private let conflict = FaberRoute.SyntheticVault.conflict

    var body: some View {
        NavigationStack {
            Group {
                if model.fixtureSyncConflictEmpty {
                    ContentUnavailableView(
                        "No Sync Conflicts",
                        systemImage: "checkmark.circle",
                        description: Text("Local and remote vault revisions are in sync.")
                    )
                } else {
                    Form {
                        Section("Conflicting Item") {
                            LabeledContent("Item", value: conflict.itemName)
                            LabeledContent("Fields", value: conflict.fieldLabel)
                        }
                        Section("Local Revision") {
                            Text(conflict.localRevision)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(conflict.localSummary)
                                .font(.headline)
                            Text(conflict.localValue)
                                .foregroundStyle(.secondary)
                        }
                        Section("Remote Revision") {
                            Text(conflict.remoteRevision)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(conflict.remoteSummary)
                                .font(.headline)
                            Text(conflict.remoteValue)
                                .foregroundStyle(.secondary)
                        }
                        Section {
                            Button("Keep Local") {
                                model.resolveFixtureSyncConflictKeepLocal()
                            }
                            .buttonStyle(.borderedProminent)
                            .accessibilityIdentifier("conflict-keep-local-button")
                            Button("Use Remote") {
                                model.fixtureSyncConflictOpen = false
                            }
                        }
                    }
                }
            }
            .navigationTitle("Sync Conflict")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if model.fixtureSyncConflictEmpty {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") {
                            model.fixtureSyncConflictOpen = false
                        }
                    }
                }
            }
        }
    }
}

private struct MobileFixtureAutoFillView: View {
    let model: MobileSession

    var body: some View {
        NavigationStack {
            Group {
                if model.fixtureAutoFillLocked {
                    ContentUnavailableView(
                        "Vault Locked",
                        systemImage: "lock.fill",
                        description: Text("Unlock Claviger to browse matching AutoFill credentials and passkeys.")
                    )
                } else if model.fixtureAutoFillEmpty {
                    ContentUnavailableView(
                        "No Matching Credentials",
                        systemImage: "key.slash",
                        description: Text("No saved logins or passkeys match this site.")
                    )
                } else {
                    List(FaberRoute.SyntheticVault.autofillCandidates) { candidate in
                        HStack(spacing: MobileMetrics.Spacing.md) {
                            Image(systemName: candidate.hasPasskey ? "person.badge.key.fill" : "key.fill")
                                .foregroundStyle(Color.accentColor)
                            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                                Text(candidate.title)
                                    .font(.headline)
                                Text("\(candidate.username) · \(candidate.domain)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if candidate.hasTOTP {
                                Text("OTP")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("AutoFill & Passkeys")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        model.fixtureAutoFillOpen = false
                    }
                }
            }
        }
    }
}
#endif

private extension View {
    @ViewBuilder
    func clavigerFixtureColorScheme(_ scheme: ColorScheme?) -> some View {
        if let scheme {
            self.preferredColorScheme(scheme)
        } else {
            self
        }
    }
}

private var mobileImportAllowedContentTypes: [UTType] {
    var types: [UTType] = [.data, .json, .commaSeparatedText, .zip, .folder]
    if let onePux = UTType(filenameExtension: "1pux") { types.append(onePux) }
    if let onePif = UTType(filenameExtension: "1pif") { types.append(onePif) }
    return types
}

private struct MobileBulkRepromptTarget: Identifiable {
    let id = UUID()
    let ids: [UUID]
    let folderID: UUID?
}

private struct MobileBulkMoveFolderSheet: View {
    @Environment(\.dismiss) private var dismiss
    let items: [ItemSummary]
    let folders: [VaultFolder]
    let onSelect: (UUID?) -> Void

    private var hasItemsInFolder: Bool {
        items.contains { $0.collectionIDs.isEmpty && $0.folderID != nil }
    }

    var body: some View {
        NavigationStack {
            List {
                if hasItemsInFolder {
                    Section {
                        Button {
                            onSelect(nil)
                        } label: {
                            Label(L10n("bulk.remove_from_folder"), systemImage: "folder.badge.minus")
                                .frame(minHeight: MobileMetrics.Touch.minTarget)
                        }
                        .accessibilityIdentifier("MobileBulkRemoveFromFolderRow")
                    }
                }
                Section {
                    if folders.isEmpty {
                        ContentUnavailableView(L10n("bulk.no_folders"), systemImage: "folder")
                    } else {
                        ForEach(folders) { folder in
                            Button {
                                onSelect(folder.id)
                            } label: {
                                Label(folder.name, systemImage: "folder")
                                    .frame(minHeight: MobileMetrics.Touch.minTarget)
                            }
                        }
                    }
                } header: {
                    Text(L10n("bulk.selected_count_fmt", items.count))
                        .monospacedDigit()
                }
            }
            .navigationTitle(L10n("bulk.move_to_folder"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel")) { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}

private struct MobileBulkRepromptSheet: View {
    let count: Int
    let isRemove: Bool
    @Binding var password: String
    let errorText: String?
    let submitting: Bool
    let onCancel: () -> Void
    let onConfirm: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(L10n("item.reprompt.banner"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Text(L10n("bulk.selected_count_fmt", count))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                Section {
                    SecureField(L10n("auth.enter_master_password"), text: $password)
                        .disabled(submitting)
                        .onSubmit {
                            if !password.isEmpty && !submitting {
                                onConfirm()
                            }
                        }
                    if let errorText, !errorText.isEmpty {
                        Text(errorText)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(isRemove ? L10n("bulk.remove_from_folder") : L10n("bulk.move_to_folder"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel"), action: onCancel)
                        .disabled(submitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(isRemove ? L10n("bulk.remove_from_folder") : L10n("bulk.move_to_folder"), action: onConfirm)
                        .disabled(password.isEmpty || submitting)
                }
            }
        }
        .presentationDetents([.medium])
    }
}
