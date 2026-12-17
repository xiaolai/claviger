import ClavigerCore
import Foundation

@MainActor
final class NativeMessagingBridge {
    static let shared = NativeMessagingBridge()

    private let server = NativeMessagingServer()
    private weak var model: VaultModel?
    private var started = false

    func start(model: VaultModel) {
        self.model = model
        model.onPhaseChanged = { [weak self] _ in
            self?.broadcastCurrentStatus()
        }
        guard !started else { return }
        let adapter = DelegateAdapter(bridge: self)
        do {
            try server.start(delegate: adapter)
            started = true
        } catch {
            // Non-fatal: desktop vault continues working even if ~/.claviger/nm.sock cannot be bound.
        }
    }

    func stop() {
        server.stop()
        started = false
    }

    func broadcastCurrentStatus() {
        let status = currentStatus()
        server.broadcastStatus(status)
    }

    var isExtensionConnected: Bool {
        server.connectedClientCount > 0
    }

    func requestExtensionFill(
        tabId: Int,
        origin: URL,
        itemId: UUID,
        timeoutMs: Int = 350
    ) async -> QuickAccessFillResult? {
        guard isExtensionConnected else { return nil }
        guard let scheme = origin.scheme?.lowercased(), let host = origin.host?.lowercased() else { return nil }
        let originStr = origin.port.map { "\(scheme)://\(host):\($0)" } ?? "\(scheme)://\(host)"
        return await server.requestQuickAccessFill(
            tabId: tabId,
            origin: originStr,
            itemId: itemId,
            timeoutMs: timeoutMs
        )
    }

    fileprivate func currentStatus() -> NativeMessagingStatus {
        guard let model else {
            return NativeMessagingStatus(unlocked: false, phase: "signedOut")
        }
        let phaseStr: String
        switch model.phase {
        case .starting: phaseStr = "starting"
        case .signedOut: phaseStr = "signedOut"
        case .locked: phaseStr = "locked"
        case .open: phaseStr = "open"
        }
        let label: String?
        if model.isLocalVault {
            label = model.localVaultURL?.deletingPathExtension().lastPathComponent ?? "Local Vault"
        } else {
            let trimmed = model.email.trimmingCharacters(in: .whitespacesAndNewlines)
            label = trimmed.isEmpty ? nil : trimmed
        }
        return NativeMessagingStatus(
            unlocked: model.phase == .open,
            phase: phaseStr,
            isLocalVault: model.isLocalVault,
            touchIDEnrolled: model.touchIDEnrolled,
            pinEnrolled: model.pinEnrolled,
            pinLength: model.pinEnrolled ? model.pinLength.rawValue : nil,
            vaultLabel: label,
            activeTab: model.activeBrowserTab ?? server.currentActiveTab
        )
    }

    fileprivate func matches(for originURL: URL) -> [NativeMessagingMatch] {
        guard let model, model.phase == .open else { return [] }
        let logins = (model.vault?.items ?? []).filter { $0.kind == .login }
        let scored = logins.compactMap { item -> (ItemSummary, Int)? in
            let score = UniversalAutofillEngine.strictOriginMatchScore(for: item, originURL: originURL)
            guard score > 0 else { return nil }
            return (item, score)
        }
        .sorted { lhs, rhs in
            if lhs.1 != rhs.1 { return lhs.1 > rhs.1 }
            return lhs.0.name.localizedCaseInsensitiveCompare(rhs.0.name) == .orderedAscending
        }
        return scored.map { item, score in
            NativeMessagingMatch(
                id: item.id,
                name: item.name,
                username: item.subtitle,
                host: item.host,
                hasTOTP: item.hasTOTP,
                reprompt: item.reprompt,
                score: score
            )
        }
    }

    fileprivate func search(query: String, origin: URL?, tabTitle: String?, limit: Int) -> [NativeMessagingMatch] {
        guard let model, model.phase == .open else { return [] }
        return UniversalAutofillEngine.searchNativeMessagingMatches(
            in: model.vault?.items ?? [],
            query: query,
            origin: origin,
            tabTitle: tabTitle,
            limit: limit,
            omniSearch: model.primaryOmniSearch
        )
    }

    private func itemMatchesOrigin(id: UUID, origin: URL) -> Bool {
        guard let model, model.phase == .open else { return false }
        guard let item = model.vault?.items.first(where: { $0.id == id }) else { return false }
        return UniversalAutofillEngine.strictOriginMatchScore(for: item, originURL: origin) > 0
    }

    fileprivate func fillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
        guard let model, model.phase == .open else { return .failure(.locked) }
        let initialRevision = model.revision
        if copyTotp && origin == nil {
            return .failure(.invalidRequest("Origin required for autofill"))
        }
        if let origin, !itemMatchesOrigin(id: id, origin: origin) {
            return .failure(.invalidRequest("Origin does not match item"))
        }
        let result = await model.resolveLoginForAutofill(itemID: id)
        if case .success = result {
            model.recordSearchUse(itemID: id)
        }
        guard model.phase == .open, model.revision == initialRevision else {
            return .failure(.locked)
        }
        if copyTotp, case .success(let payload) = result, let totp = payload.totp, !totp.isEmpty {
            model.copySecret(totp)
            return .success(NativeMessagingFillPayload(
                itemId: payload.itemId,
                username: payload.username,
                password: payload.password,
                totp: totp,
                totpCopied: true
            ))
        }
        return result
    }

    fileprivate func totp(id: UUID, origin: URL?) async -> Result<String, NativeMessagingError> {
        guard let model, model.phase == .open else { return .failure(.locked) }
        let initialRevision = model.revision
        if let origin, !itemMatchesOrigin(id: id, origin: origin) {
            return .failure(.invalidRequest("Origin does not match item"))
        }
        let result = await model.resolveLoginForAutofill(itemID: id)
        if case .success = result {
            model.recordSearchUse(itemID: id)
        }
        guard model.phase == .open, model.revision == initialRevision else {
            return .failure(.locked)
        }
        switch result {
        case .success(let payload):
            if let code = payload.totp, !code.isEmpty {
                return .success(code)
            }
            return .failure(.notFound)
        case .failure(let err):
            return .failure(err)
        }
    }

    fileprivate func generatePassword(mode: String) -> Result<String, NativeMessagingError> {
        do {
            if mode == "passphrase" {
                return .success(try ClavigerPreferences.shared.passphraseOptions.generate())
            }
            return .success(try ClavigerPreferences.shared.passwordOptions.generate())
        } catch {
            return .failure(.failed("Could not generate password"))
        }
    }

    fileprivate func updatePassword(id: UUID, password: String, origin: URL?) async -> NativeMessagingSaveResult {
        guard let model, model.phase == .open else {
            return NativeMessagingSaveResult(saved: false, itemId: id, error: "Vault is locked")
        }
        guard let origin else {
            return NativeMessagingSaveResult(saved: false, itemId: id, error: "Origin required to update password")
        }
        if !itemMatchesOrigin(id: id, origin: origin) {
            return NativeMessagingSaveResult(saved: false, itemId: id, error: "Origin does not match item")
        }
        guard !password.isEmpty else {
            return NativeMessagingSaveResult(saved: false, itemId: id, error: "Missing password")
        }
        guard !model.hasActiveInteractiveItemEdit else {
            return NativeMessagingSaveResult(saved: false, itemId: id, error: "An item edit is already in progress in Claviger Desktop")
        }
        do {
            let draft = try await model.prepareItemEdit(id, vaultID: nil, useExplicitVaultID: true, password: nil)
            do {
                try await model.saveItemEdit(draft, change: .password(password))
                return NativeMessagingSaveResult(saved: true, itemId: id)
            } catch {
                model.cancelItemEdit(draft.id)
                throw error
            }
        } catch {
            return NativeMessagingSaveResult(saved: false, itemId: id, error: model.alert ?? error.localizedDescription)
        }
    }

    fileprivate func saveLogin(
        origin: URL,
        username: String,
        password: String,
        name: String?
    ) async -> NativeMessagingSaveResult {
        guard let model, model.phase == .open else {
            return NativeMessagingSaveResult(saved: false, error: "Vault is locked")
        }
        let resolvedName = name?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
            ? name!.trimmingCharacters(in: .whitespacesAndNewlines)
            : (origin.host ?? origin.absoluteString)
        let website = origin.absoluteString
        let login = NewLogin(username: username, password: password, website: website)
        guard login.isValid else {
            return NativeMessagingSaveResult(saved: false, error: "Invalid login payload")
        }
        guard !model.hasActiveInteractiveItemEdit else {
            return NativeMessagingSaveResult(saved: false, error: "An item edit is already in progress in Claviger Desktop")
        }
        let outcome = await model.createItem(
            name: resolvedName,
            notes: "",
            details: .login(login),
            uris: [EditableURI(uri: website, match: 3)]
        )
        switch outcome {
        case .completed(let id):
            return NativeMessagingSaveResult(saved: true, itemId: id, error: nil)
        case .partialFailure(let id, _, _, _, _, _, _):
            return NativeMessagingSaveResult(saved: false, itemId: id, error: model.alert)
        case .unconfirmedAttachmentsBlocked, .failed:
            return NativeMessagingSaveResult(saved: false, itemId: nil, error: model.alert)
        }
    }

    fileprivate func activeTabUpdated(_ tab: NativeMessagingActiveTab) {
        model?.activeBrowserTab = tab
        QuickAccessController.shared.updateActiveBrowserTab(tab)
    }

    fileprivate func requestUnlock(method: String, secret: String?) async -> Bool {
        guard let model else { return false }
        if model.phase == .open { return true }
        switch method {
        case "touchID":
            guard model.touchIDEnrolled else { return false }
            return await model.unlockWithTouchIDAndAwait()
        case "pin":
            guard model.pinEnrolled, let secret, PINUnlockCrypto.isValidPIN(secret, length: model.pinLength) else { return false }
            return await model.unlockWithPINAndAwait(secret)
        case "password":
            guard let secret, !secret.isEmpty else { return false }
            return await model.unlockAndAwait(secret)
        default:
            return false
        }
    }

    fileprivate func requestLock() {
        model?.lock()
    }

    fileprivate func passkeyQuery(
        rpId: String,
        allowedCredentialIds: [Data]
    ) async -> Result<[NativeMessagingPasskeyCandidate], NativeMessagingError> {
        guard let model, model.phase == .open else { return .failure(.locked) }
        return await model.queryWebsitePasskeys(rpId: rpId, allowedCredentialIds: allowedCredentialIds)
    }

    fileprivate func passkeyAssert(
        rpId: String,
        itemId: UUID,
        credentialId: Data,
        allowedCredentialIds: [Data],
        clientDataHash: Data
    ) async -> Result<NativeMessagingPasskeyAssertionResult, NativeMessagingError> {
        guard let model, model.phase == .open else { return .failure(.locked) }
        return await model.assertWebsitePasskey(
            rpId: rpId,
            itemId: itemId,
            credentialId: credentialId,
            allowedCredentialIds: allowedCredentialIds,
            clientDataHash: clientDataHash
        )
    }

    fileprivate func passkeyCreate(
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
        guard let model, model.phase == .open else { return .failure(.locked) }
        return await model.createWebsitePasskey(
            origin: origin,
            rpId: rpId,
            rpName: rpName,
            userHandle: userHandle,
            userName: userName,
            userDisplayName: userDisplayName,
            excludedCredentialIds: excludedCredentialIds,
            clientDataHash: clientDataHash,
            itemId: itemId
        )
    }

    private final class DelegateAdapter: NativeMessagingVaultDelegate, @unchecked Sendable {
        private weak var bridge: NativeMessagingBridge?

        init(bridge: NativeMessagingBridge) {
            self.bridge = bridge
        }

        func nativeMessagingStatus() async -> NativeMessagingStatus {
            await MainActor.run {
                bridge?.currentStatus() ?? NativeMessagingStatus(unlocked: false, phase: "signedOut")
            }
        }

        func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch] {
            await MainActor.run {
                bridge?.matches(for: originURL) ?? []
            }
        }

        func nativeMessagingSearch(query: String, origin: URL?, tabTitle: String?, limit: Int) async -> [NativeMessagingMatch] {
            await MainActor.run {
                bridge?.search(query: query, origin: origin, tabTitle: tabTitle, limit: limit) ?? []
            }
        }

        func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
            guard let bridge else { return .failure(.locked) }
            return await bridge.fillItem(id: id, origin: origin, copyTotp: copyTotp)
        }

        func nativeMessagingTOTP(id: UUID, origin: URL?) async -> Result<String, NativeMessagingError> {
            guard let bridge else { return .failure(.locked) }
            return await bridge.totp(id: id, origin: origin)
        }

        func nativeMessagingGeneratePassword(mode: String) async -> Result<String, NativeMessagingError> {
            await MainActor.run {
                bridge?.generatePassword(mode: mode) ?? .failure(.locked)
            }
        }

        func nativeMessagingSaveLogin(
            origin: URL,
            username: String,
            password: String,
            name: String?
        ) async -> NativeMessagingSaveResult {
            guard let bridge else {
                return NativeMessagingSaveResult(saved: false, error: "Bridge unavailable")
            }
            return await bridge.saveLogin(origin: origin, username: username, password: password, name: name)
        }

        func nativeMessagingUpdatePassword(
            id: UUID,
            password: String,
            origin: URL?
        ) async -> NativeMessagingSaveResult {
            guard let bridge else {
                return NativeMessagingSaveResult(saved: false, itemId: id, error: "Bridge unavailable")
            }
            return await bridge.updatePassword(id: id, password: password, origin: origin)
        }

        func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async {
            await MainActor.run {
                bridge?.activeTabUpdated(tab)
            }
        }

        func nativeMessagingRequestUnlock(method: String, secret: String?) async -> Bool {
            guard let bridge else { return false }
            return await bridge.requestUnlock(method: method, secret: secret)
        }

        func nativeMessagingRequestLock() async {
            await MainActor.run {
                bridge?.requestLock()
            }
        }

        func nativeMessagingPasskeyQuery(
            origin: String,
            rpId: String,
            allowedCredentialIds: [Data]
        ) async -> Result<[NativeMessagingPasskeyCandidate], NativeMessagingError> {
            guard let bridge else { return .failure(.locked) }
            return await bridge.passkeyQuery(rpId: rpId, allowedCredentialIds: allowedCredentialIds)
        }

        func nativeMessagingPasskeyAssert(
            origin: String,
            rpId: String,
            itemId: UUID,
            credentialId: Data,
            allowedCredentialIds: [Data],
            clientDataHash: Data
        ) async -> Result<NativeMessagingPasskeyAssertionResult, NativeMessagingError> {
            guard let bridge else { return .failure(.locked) }
            return await bridge.passkeyAssert(
                rpId: rpId,
                itemId: itemId,
                credentialId: credentialId,
                allowedCredentialIds: allowedCredentialIds,
                clientDataHash: clientDataHash
            )
        }

        func nativeMessagingPasskeyCreate(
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
            guard let bridge else { return .failure(.locked) }
            return await bridge.passkeyCreate(
                origin: origin,
                rpId: rpId,
                rpName: rpName,
                userHandle: userHandle,
                userName: userName,
                userDisplayName: userDisplayName,
                excludedCredentialIds: excludedCredentialIds,
                clientDataHash: clientDataHash,
                itemId: itemId
            )
        }
    }
}
