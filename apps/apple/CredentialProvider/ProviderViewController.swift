import AppKit
import AuthenticationServices
import Foundation
import LocalAuthentication

final class ProviderViewController: ASCredentialProviderViewController, NSSearchFieldDelegate {
    private let server = NSTextField(string: "")
    private let email = NSTextField(string: "")
    private let password = NSSecureTextField(string: "")
    private let otp = NSTextField(string: "")
    private let pinField = NSSecureTextField(string: "")
    private let proof = NSSecureTextField(string: "")
    private let searchField = NSSearchField(string: "")
    private let status = NSTextField(wrappingLabelWithString: "")
    private let origin = NSTextField(wrappingLabelWithString: "")
    private let choices = NSPopUpButton()
    private let touchIDButton = NSButton(title: L10n("auth.unlock_with_touch_id"), target: nil, action: nil)
    private let pinUnlockButton = NSButton(title: L10n("auth.unlock_with_pin"), target: nil, action: nil)
    private let signInButton = NSButton(title: L10n("auth.sign_in"), target: nil, action: nil)
    private let searchAllButton = NSButton(title: L10n("autofill.search_all_items"), target: nil, action: nil)
    private let fillButton = NSButton(title: L10n("autofill.fill_password"), target: nil, action: nil)
    private let secondaryUnlockRow = NSStackView()
    private var request: CredentialProviderRequest?
    private var matches: [CredentialProviderChoice] = []
    private var allLoginItems: [ItemSummary] = []
    private var filteredFallbackItems: [ItemSummary] = []
    private var searchingAll = false
    private var cachedAccount: LockedVault?
    private var pinEnrolled = false
    private var pinLength: PINLength = .six
    private var session: VaultSession?
    private var directory: URL?
    private var generation: UInt64 = 0
    private var biometricVerified = false

    override func loadView() {
        let container = NSView(frame: NSRect(
            x: CredentialProviderMetrics.zero,
            y: CredentialProviderMetrics.zero,
            width: CredentialProviderMetrics.containerWidth,
            height: CredentialProviderMetrics.containerHeight
        ))
        container.userInterfaceLayoutDirection = ClavigerL10n.isRTL ? .rightToLeft : .leftToRight
        let heading = NSTextField(labelWithString: "Claviger")
        heading.font = .systemFont(ofSize: CredentialProviderMetrics.headingFontSize, weight: .semibold)
        server.placeholderString = L10n("autofill.server_placeholder")
        email.placeholderString = L10n("item.field.email")
        password.placeholderString = L10n("auth.master_password")
        otp.placeholderString = L10n("auth.authenticator_code_optional")
        pinField.placeholderString = L10n("auth.enter_pin_fmt", pinLength.rawValue)
        pinField.delegate = self
        proof.placeholderString = L10n("autofill.proof_placeholder")
        for ltrField in [server, email, password, otp, pinField, proof] {
            ltrField.userInterfaceLayoutDirection = .leftToRight
            ltrField.baseWritingDirection = .leftToRight
        }
        searchField.placeholderString = L10n("autofill.search_placeholder")
        searchField.target = self
        searchField.action = #selector(searchQueryChanged)
        searchField.delegate = self
        touchIDButton.target = self
        touchIDButton.action = #selector(unlockWithBiometrics)
        pinUnlockButton.target = self
        pinUnlockButton.action = #selector(unlockWithPIN)
        signInButton.target = self
        signInButton.action = #selector(signIn)
        signInButton.keyEquivalent = "\r"
        searchAllButton.target = self
        searchAllButton.action = #selector(enterSearchAll)
        fillButton.target = self
        fillButton.action = #selector(fill)
        choices.target = self
        choices.action = #selector(updateProof)
        let cancelButton = NSButton(title: L10n("common.cancel"), target: self, action: #selector(cancel))
        secondaryUnlockRow.setViews([touchIDButton, pinUnlockButton], in: .leading)
        secondaryUnlockRow.orientation = .horizontal
        secondaryUnlockRow.spacing = CredentialProviderMetrics.buttonRowSpacing
        secondaryUnlockRow.alignment = .centerY
        let primaryActionRow = NSStackView(views: [cancelButton, searchAllButton, signInButton, fillButton])
        primaryActionRow.orientation = .horizontal
        primaryActionRow.spacing = CredentialProviderMetrics.buttonRowSpacing
        primaryActionRow.alignment = .centerY
        let buttonGroup = NSStackView(views: [secondaryUnlockRow, primaryActionRow])
        buttonGroup.orientation = .vertical
        buttonGroup.alignment = .leading
        buttonGroup.spacing = CredentialProviderMetrics.buttonRowSpacing
        let stack = NSStackView(views: [heading, origin, pinField, server, email, password, otp, searchField, choices, proof, status, buttonGroup])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = CredentialProviderMetrics.stackSpacing
        stack.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: container.topAnchor, constant: CredentialProviderMetrics.contentInsetTop),
            stack.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: CredentialProviderMetrics.contentInsetHorizontal),
            stack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -CredentialProviderMetrics.contentInsetHorizontal),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: container.bottomAnchor, constant: -CredentialProviderMetrics.contentInsetBottom),
        ] + [server, email, password, otp, pinField, searchField, choices, proof, status, origin, buttonGroup].map {
            $0.widthAnchor.constraint(equalTo: stack.widthAnchor)
        })
        view = container
        refreshControls()
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        prepare(CredentialProviderRequest(services: serviceIdentifiers))
    }

    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        prepare(CredentialProviderRequest(oneTimeCodeServices: serviceIdentifiers))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                        requestParameters: ASPasskeyCredentialRequestParameters) {
        prepare(CredentialProviderRequest(parameters: requestParameters))
    }

    override func viewDidDisappear() {
        super.viewDidDisappear()
        invalidate()
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        guard let record = credentialIdentity.recordIdentifier, let id = UUID(uuidString: record) else {
            stop(.credentialIdentityNotFound)
            return
        }
        prepare(CredentialProviderRequest(services: [credentialIdentity.serviceIdentifier], recordID: id))
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        stop(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        prepare(CredentialProviderRequest(systemRequest: credentialRequest))
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        prepare(CredentialProviderRequest(registrationRequest: registrationRequest))
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        stop(.userInteractionRequired)
    }

    private func prepare(_ request: CredentialProviderRequest?) {
        invalidate()
        guard let request else {
            stop(.credentialIdentityNotFound)
            return
        }
        self.request = request
        if isViewLoaded { refreshControls() }
        probeOfflineAccount(for: request)
    }

    private func probeOfflineAccount(for request: CredentialProviderRequest) {
        let revision = generation
        Task {
            guard let location = try? request.sessionDirectory() else { return }
            let probe = VaultSession(stateDirectory: location.url)
            let result = try? await probe.probeOfflineMetadata()
            await probe.lock()
            if location.removeOnClose {
                try? FileManager.default.removeItem(at: location.url)
            }
            guard revision == generation else { return }
            cachedAccount = result?.account
            pinEnrolled = result?.pinEnrolled ?? false
            if let length = result?.pinLength { pinLength = length }
            if isViewLoaded { refreshControls() }
        }
    }

    func controlTextDidChange(_ obj: Notification) {
        guard let field = obj.object as? NSTextField else { return }
        if field === pinField {
            let digits = PINUnlockCrypto.filterDigits(pinField.stringValue, length: pinLength)
            if digits != pinField.stringValue {
                pinField.stringValue = digits
            }
            refreshControls()
        } else if field === searchField, searchingAll {
            renderFallbackSearchResults()
        }
    }

    @objc private func searchQueryChanged() {
        guard searchingAll else { return }
        renderFallbackSearchResults()
    }

    @objc private func enterSearchAll() {
        guard session != nil, canUseSearchAllFallback, !allLoginItems.isEmpty else { return }
        searchingAll = true
        searchField.stringValue = ""
        status.stringValue = L10n("autofill.status.search_all")
        renderFallbackSearchResults()
        refreshControls()
        view.window?.makeFirstResponder(searchField)
    }

    @objc private func signIn() {
        guard session == nil, let request, !password.stringValue.isEmpty else { return }
        let endpoint = server.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let login = email.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = password.stringValue
        let code = otp.stringValue
        let useCachedOffline = cachedAccount != nil && endpoint.isEmpty && login.isEmpty
        password.stringValue = ""
        otp.stringValue = ""
        signInButton.isEnabled = false
        pinUnlockButton.isEnabled = false
        touchIDButton.isEnabled = false
        status.stringValue = L10n("autofill.status.opening")
        let revision = generation
        let isRegisterPasskey: Bool
        if case .registerPasskey = request {
            isRegisterPasskey = true
        } else {
            isRegisterPasskey = false
        }
        let location: (url: URL, removeOnClose: Bool)
        if useCachedOffline || isRegisterPasskey {
            guard let shared = try? request.sessionDirectory() else { stop(.failed); return }
            location = shared
        } else {
            // Online sign-in with offline:false MUST run in an isolated ephemeral directory
            // so it never collides with the desktop app's lock or deletes its offline cache.
            let ephemeral = FileManager.default.temporaryDirectory
                .appendingPathComponent("claviger-provider-online-\(UUID())", isDirectory: true)
            location = (ephemeral, true)
        }
        let work = location.url
        let current = VaultSession(stateDirectory: work)
        directory = location.removeOnClose ? work : nil
        session = current
        Task {
            do {
                if useCachedOffline {
                    _ = try await current.restore()
                    _ = try await current.unlock(password: secret)
                } else {
                    _ = try await current.signIn(server: endpoint, email: login, password: secret, code: code, offline: false)
                }
                let results = try await request.choices(in: current)
                let eligibleLogins = (try? await current.providerEligibleLogins()) ?? []
                guard revision == generation else { return }
                handleUnlocked(eligibleLogins: eligibleLogins, matches: results)
            } catch {
                guard revision == generation else { return }
                invalidate(keepRequest: true)
                status.stringValue = error.localizedDescription
                refreshControls()
            }
        }
    }

    @objc private func unlockWithPIN() {
        guard session == nil, let request, pinEnrolled else { return }
        let entered = PINUnlockCrypto.filterDigits(pinField.stringValue, length: pinLength)
        guard PINUnlockCrypto.isValidPIN(entered, length: pinLength) else {
            status.stringValue = L10n("auth.pin_numeric_error_fmt", pinLength.rawValue)
            refreshControls()
            return
        }
        pinField.stringValue = ""
        pinUnlockButton.isEnabled = false
        touchIDButton.isEnabled = false
        signInButton.isEnabled = false
        status.stringValue = L10n("autofill.status.unlocking_pin")
        let revision = generation
        guard let location = try? request.sessionDirectory() else { stop(.failed); return }
        let work = location.url
        let current = VaultSession(stateDirectory: work)
        directory = location.removeOnClose ? work : nil
        session = current
        Task {
            do {
                _ = try await current.restore()
                _ = try await current.unlockWithPIN(entered)
                let results = try await request.choices(in: current)
                let eligibleLogins = (try? await current.providerEligibleLogins()) ?? []
                guard revision == generation else { return }
                handleUnlocked(eligibleLogins: eligibleLogins, matches: results)
            } catch {
                let updatedPIN = await current.pinState()
                guard revision == generation else { return }
                pinEnrolled = updatedPIN.enrolled
                if let length = updatedPIN.length { pinLength = length }
                invalidate(keepRequest: true)
                status.stringValue = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                refreshControls()
            }
        }
    }

    @objc private func unlockWithBiometrics() {
        guard session == nil, let request else { return }
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            status.stringValue = authError?.localizedDescription ?? L10n("auth.biometrics.unavailable")
            refreshControls()
            return
        }
        touchIDButton.isEnabled = false
        pinUnlockButton.isEnabled = false
        signInButton.isEnabled = false
        status.stringValue = L10n("auth.biometrics.verifying_fmt", biometricLabel(for: context))
        let revision = generation
        let reason = L10n("auth.biometrics.autofill_reason")
        Task {
            do {
                let verified = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
                guard revision == generation else { return }
                guard verified else {
                    status.stringValue = L10n("auth.biometrics.failed")
                    refreshControls()
                    return
                }
                guard let location = try? request.sessionDirectory() else { stop(.failed); return }
                let work = location.url
                let current = VaultSession(stateDirectory: work)
                directory = location.removeOnClose ? work : nil
                session = current
                _ = try await current.restore()
                _ = try await current.unlockWithTouchID()
                let results = try await request.choices(in: current)
                let eligibleLogins = (try? await current.providerEligibleLogins()) ?? []
                guard revision == generation else { return }
                biometricVerified = true
                handleUnlocked(eligibleLogins: eligibleLogins, matches: results)
            } catch {
                guard revision == generation else { return }
                invalidate(keepRequest: true)
                status.stringValue = error.localizedDescription
                refreshControls()
            }
        }
    }

    private var canUseSearchAllFallback: Bool {
        guard let request else { return false }
        switch request {
        case .password, .oneTimeCode: return true
        case .passkey, .registerPasskey: return false
        }
    }

    private func handleUnlocked(eligibleLogins: [ItemSummary], matches results: [CredentialProviderChoice]) {
        if let activeSession = session {
            Task.detached(priority: .utility) {
                let passwords = (try? await activeSession.credentialIndexMetadata()) ?? []
                let passkeys = (try? await activeSession.passkeyIndexMetadata()) ?? []
                let pwRecords = AutoFillIdentityCoordinator.buildPasswordRecords(from: passwords).map {
                    PasswordIdentityRecord(recordID: $0.recordID, serviceIdentifier: $0.serviceIdentifier, isURL: $0.isURL, user: $0.user)
                }
                let pkRecords = AutoFillIdentityCoordinator.buildPasskeyRecords(from: passkeys).map {
                    PasskeyIdentityRecord(
                        recordID: $0.recordID,
                        relyingPartyIdentifier: $0.relyingPartyIdentifier,
                        userName: $0.userName,
                        credentialID: $0.credentialID,
                        userHandle: $0.userHandle
                    )
                }
                try? await CredentialIdentityStoreSync.replaceAll(passwords: pwRecords, passkeys: pkRecords)
            }
        }
        matches = results
        if case .oneTimeCode = request {
            allLoginItems = eligibleLogins.filter(\.hasTOTP)
        } else {
            allLoginItems = eligibleLogins
        }
        if matches.isEmpty {
            if canUseSearchAllFallback && !allLoginItems.isEmpty {
                searchingAll = true
                searchField.stringValue = ""
                status.stringValue = L10n("autofill.status.no_exact_match")
                renderFallbackSearchResults()
            } else {
                invalidate(keepRequest: true)
                status.stringValue = L10n("autofill.status.no_matches")
            }
        } else {
            searchingAll = false
            let menu = NSMenu()
            menu.autoenablesItems = false
            for (index, choice) in matches.enumerated() {
                let item = NSMenuItem(title: choice.label, action: nil, keyEquivalent: "")
                item.representedObject = index
                menu.addItem(item)
            }
            choices.menu = menu
            choices.selectItem(at: 0)
            status.stringValue = ""
        }
        refreshControls()
    }

    private func renderFallbackSearchResults() {
        let rawQuery = searchField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if let session {
            let response = session.omniSearch(
                OmniSearchRequest(
                    query: rawQuery,
                    scope: OmniSearchScope(kind: "login"),
                    limit: 50
                )
            )
            let byID = Dictionary(allLoginItems.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let ranked = response.hits.compactMap { $0.uuid.flatMap { byID[$0] } }
            filteredFallbackItems = ranked.isEmpty && rawQuery.isEmpty ? Array(allLoginItems.prefix(50)) : ranked
        } else if rawQuery.isEmpty {
            filteredFallbackItems = Array(allLoginItems.prefix(50))
        } else {
            filteredFallbackItems = ItemSummary.matching(rawQuery, in: allLoginItems)
        }
        let menu = NSMenu()
        menu.autoenablesItems = false
        if filteredFallbackItems.isEmpty {
            let empty = NSMenuItem(title: L10n("autofill.status.no_search_match_fmt", searchField.stringValue), action: nil, keyEquivalent: "")
            empty.isEnabled = false
            menu.addItem(empty)
        } else {
            for (index, item) in filteredFallbackItems.enumerated() {
                let secondary = [item.subtitle, item.host]
                    .compactMap { value -> String? in
                        guard let value, !value.isEmpty else { return nil }
                        return value
                    }
                    .joined(separator: " · ")
                let title = secondary.isEmpty ? item.name : "\(item.name) (\(secondary))"
                let menuItem = NSMenuItem(title: title, action: nil, keyEquivalent: "")
                menuItem.representedObject = index
                menu.addItem(menuItem)
            }
        }
        choices.menu = menu
        if !filteredFallbackItems.isEmpty {
            choices.selectItem(at: 0)
        }
        fillButton.isEnabled = !filteredFallbackItems.isEmpty
        updateProof()
    }

    private func biometricLabel(for context: LAContext = LAContext()) -> String {
        switch context.biometryType {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        case .opticID: "Optic ID"
        default: L10n("auth.biometrics.generic")
        }
    }

    private func canEvaluateBiometrics() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    @objc private func fill() {
        guard fillButton.isEnabled, let current = session, let request else { return }
        let entered = proof.stringValue
        proof.stringValue = ""
        let revision = generation
        let verifiedBiometrically = biometricVerified
        if searchingAll {
            guard let fallbackItem = selectedFallbackItem else { return }
            fillButton.isEnabled = false
            let fillingOneTimeCode: Bool
            if case .oneTimeCode = request {
                fillingOneTimeCode = true
            } else {
                fillingOneTimeCode = false
            }
            Task {
                do {
                    if fillingOneTimeCode {
                        guard #available(macOS 15.0, *) else { throw PilotError.unavailable }
                        var disclosure = try await current.request(.copyTOTP, item: fallbackItem.id)
                        if case .prompt(let ticket) = disclosure {
                            guard !entered.isEmpty else {
                                await current.cancelDisclosure()
                                throw PilotError.wrongPassword
                            }
                            disclosure = try await current.authorize(ticket, password: entered)
                        }
                        guard revision == generation else { return }
                        guard case .value(let code) = disclosure, !code.isEmpty else { throw PilotError.unavailable }
                        invalidate()
                        extensionContext.completeOneTimeCodeRequest(
                            using: ASOneTimeCodeCredential(code: code),
                            completionHandler: nil
                        )
                    } else {
                        let disclosed = try await current.revealProviderFallbackPassword(
                            item: fallbackItem.id,
                            passwordProof: entered.isEmpty ? nil : entered
                        )
                        guard revision == generation else { return }
                        invalidate()
                        extensionContext.completeRequest(
                            withSelectedCredential: ASPasswordCredential(user: disclosed.username, password: disclosed.password),
                            completionHandler: nil
                        )
                    }
                } catch {
                    guard revision == generation else { return }
                    status.stringValue = error.localizedDescription
                    refreshControls()
                }
            }
            return
        }
        guard let choice = selectedCandidate else { return }
        fillButton.isEnabled = false
        Task {
            do {
                let response = try await request.response(in: current, for: choice,
                                                          password: entered,
                                                          biometricVerified: verifiedBiometrically)
                guard revision == generation else { return }
                if case .registerPasskey = request {
                    let passwords = (try? await current.credentialIndexMetadata()) ?? []
                    let passkeys = (try? await current.passkeyIndexMetadata()) ?? []
                    let pwRecords = AutoFillIdentityCoordinator.buildPasswordRecords(from: passwords).map {
                        PasswordIdentityRecord(recordID: $0.recordID, serviceIdentifier: $0.serviceIdentifier, isURL: $0.isURL, user: $0.user)
                    }
                    let pkRecords = AutoFillIdentityCoordinator.buildPasskeyRecords(from: passkeys).map {
                        PasskeyIdentityRecord(
                            recordID: $0.recordID,
                            relyingPartyIdentifier: $0.relyingPartyIdentifier,
                            userName: $0.userName,
                            credentialID: $0.credentialID,
                            userHandle: $0.userHandle
                        )
                    }
                    try? await CredentialIdentityStoreSync.replaceAll(passwords: pwRecords, passkeys: pkRecords)
                }
                invalidate()
                response.complete(in: extensionContext)
            } catch {
                guard revision == generation else { return }
                status.stringValue = error.localizedDescription
                refreshControls()
            }
        }
    }

    @objc private func updateProof() {
        proof.stringValue = ""
        if searchingAll {
            proof.isHidden = selectedFallbackItem?.reprompt != true
        } else {
            proof.isHidden = biometricVerified || selectedCandidate?.requiresPassword != true
        }
    }

    private var selectedCandidate: CredentialProviderChoice? {
        guard !searchingAll,
              let index = choices.selectedItem?.representedObject as? Int,
              matches.indices.contains(index) else { return nil }
        return matches[index]
    }

    private var selectedFallbackItem: ItemSummary? {
        guard searchingAll,
              let index = choices.selectedItem?.representedObject as? Int,
              filteredFallbackItems.indices.contains(index) else { return nil }
        return filteredFallbackItems[index]
    }

    @objc private func cancel() {
        stop(.userCanceled)
    }

    private func stop(_ code: ASExtensionError.Code) {
        invalidate()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private func refreshControls() {
        origin.stringValue = request?.label.map { L10n("autofill.requested_for_fmt", $0) } ?? ""
        let unlocked = session != nil
        let selecting = unlocked && (!matches.isEmpty || searchingAll)
        let biometricsAvailable = canEvaluateBiometrics()
        for field in [server, email, password, otp] { field.isHidden = selecting }
        pinField.placeholderString = L10n("auth.enter_pin_fmt", pinLength.rawValue)
        pinField.isHidden = selecting || !pinEnrolled
        pinUnlockButton.isHidden = selecting || !pinEnrolled
        pinUnlockButton.isEnabled = session == nil && request != nil && pinEnrolled && PINUnlockCrypto.isValidPIN(pinField.stringValue, length: pinLength)
        touchIDButton.title = L10n("auth.unlock_with_biometric_fmt", biometricLabel())
        touchIDButton.isHidden = selecting || !biometricsAvailable
        touchIDButton.isEnabled = session == nil && request != nil && biometricsAvailable
        secondaryUnlockRow.isHidden = touchIDButton.isHidden && pinUnlockButton.isHidden
        signInButton.isHidden = selecting
        signInButton.isEnabled = session == nil && request != nil
        searchField.isHidden = !searchingAll || !unlocked
        searchAllButton.isHidden = !selecting || searchingAll || !canUseSearchAllFallback || allLoginItems.isEmpty
        searchAllButton.isEnabled = unlocked
        choices.isHidden = !selecting
        fillButton.isHidden = !selecting
        fillButton.isEnabled = selecting && (searchingAll ? !filteredFallbackItems.isEmpty : !matches.isEmpty)
        fillButton.title = request?.actionTitle ?? L10n("autofill.fill_password")
        updateProof()
    }

    private func invalidate(keepRequest: Bool = false) {
        generation &+= 1
        biometricVerified = false
        if !keepRequest {
            request = nil
            cachedAccount = nil
            pinEnrolled = false
        }
        let oldSession = session
        let oldDirectory = directory
        session = nil
        directory = nil
        matches = []
        allLoginItems = []
        filteredFallbackItems = []
        searchingAll = false
        if isViewLoaded {
            password.stringValue = ""
            pinField.stringValue = ""
            proof.stringValue = ""
            otp.stringValue = ""
            searchField.stringValue = ""
            choices.removeAllItems()
        }
        if let oldSession {
            Task {
                await oldSession.lock()
                if let oldDirectory { try? FileManager.default.removeItem(at: oldDirectory) }
            }
        }
    }

}
