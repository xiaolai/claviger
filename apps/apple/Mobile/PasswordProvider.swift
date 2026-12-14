import AuthenticationServices
import LocalAuthentication
import UIKit

final class PasswordProvider: ASCredentialProviderViewController {
    private let server = UITextField()
    private let email = UITextField()
    private let password = UITextField()
    private let code = UITextField()
    private let pinField = UITextField()
    private let proof = UITextField()
    private let searchField = UITextField()
    private let origin = UILabel()
    private let accountBadge = UILabel()
    private let status = UILabel()
    private let formCard = UIView()
    private let pinCard = UIView()
    private let biometricButton = UIButton(type: .system)
    private let pinUnlockButton = UIButton(type: .system)
    private let manualToggleButton = UIButton(type: .system)
    private let signInButton = UIButton(type: .system)
    private let choices = UIStackView()

    private var request: CredentialProviderRequest?
    private var session: VaultSession?
    private var directory: URL?
    private var cleanupTask: Task<Void, Never>?
    private var requestGeneration = 0
    private var didFinishRequest = false
    private var isCompletingRequest = false
    private var busy = false
    private var selected: CredentialProviderChoice?
    private var selectedFallbackItem: ItemSummary?
    private var biometricVerified = false
    private var isDirectCredentialSelection = false
    private var didAutoPromptBiometrics = false

    private var cachedAccount: LockedVault?
    private var pinEnrolled = false
    private var pinLength: PINLength = .six
    private var showManualSignIn = false
    private var searchingAll = false
    private var itemSummaries: [UUID: ItemSummary] = [:]
    private var allLoginItems: [ItemSummary] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground
        view.semanticContentAttribute = ClavigerL10n.isRTL ? .forceRightToLeft : .forceLeftToRight
        for ltrField in [server, email, password, code, pinField, proof] {
            ltrField.semanticContentAttribute = .forceLeftToRight
            ltrField.textAlignment = .left
        }

        let iconView = UIImageView(image: UIImage(systemName: "key.fill"))
        iconView.tintColor = .systemBlue
        iconView.contentMode = .scaleAspectFit
        iconView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            iconView.widthAnchor.constraint(equalToConstant: MobileMetrics.Control.providerIconSize),
            iconView.heightAnchor.constraint(equalToConstant: MobileMetrics.Control.providerIconSize),
        ])

        let heading = UILabel()
        heading.font = .preferredFont(forTextStyle: .title2)
        heading.text = "Claviger"

        let headerRow = UIStackView(arrangedSubviews: [iconView, heading])
        headerRow.axis = .horizontal
        headerRow.spacing = MobileMetrics.Spacing.item
        headerRow.alignment = .center

        origin.font = .preferredFont(forTextStyle: .subheadline)
        origin.textColor = .secondaryLabel
        origin.numberOfLines = 0

        accountBadge.font = .preferredFont(forTextStyle: .caption1)
        accountBadge.textColor = .secondaryLabel
        accountBadge.numberOfLines = 1
        accountBadge.lineBreakMode = .byTruncatingMiddle
        accountBadge.isHidden = true

        status.font = .preferredFont(forTextStyle: .footnote)
        status.textColor = .secondaryLabel
        status.numberOfLines = 0

        choices.axis = .vertical
        choices.spacing = MobileMetrics.Spacing.item

        configure(server, prompt: L10n("autofill.server_placeholder"), keyboard: .URL)
        configure(email, prompt: L10n("item.field.email"), keyboard: .emailAddress)
        configure(password, prompt: L10n("auth.master_password"), secret: true)
        configure(code, prompt: L10n("auth.authenticator_code_optional"), keyboard: .numberPad)
        configure(pinField, prompt: L10n("auth.enter_pin_fmt", pinLength.rawValue), keyboard: .numberPad, secret: true)
        pinField.textContentType = .oneTimeCode
        pinField.addTarget(self, action: #selector(pinFieldChanged), for: .editingChanged)
        configure(proof, prompt: L10n("autofill.proof_placeholder"), secret: true)
        configure(searchField, prompt: L10n("autofill.search_placeholder"))
        searchField.clearButtonMode = .whileEditing
        searchField.returnKeyType = .search
        let searchIcon = UIImageView(image: UIImage(systemName: "magnifyingglass"))
        searchIcon.tintColor = .secondaryLabel
        searchIcon.contentMode = .center
        searchIcon.frame = CGRect(
            x: MobileMetrics.Control.zero,
            y: MobileMetrics.Control.zero,
            width: MobileMetrics.Control.providerSearchIconSize,
            height: MobileMetrics.Control.providerSearchIconSize
        )
        searchField.leftView = searchIcon
        searchField.leftViewMode = .always
        searchField.addTarget(self, action: #selector(searchQueryChanged), for: .editingChanged)
        searchField.isHidden = true

        formCard.backgroundColor = .secondarySystemGroupedBackground
        formCard.layer.cornerRadius = MobileMetrics.Radius.card
        formCard.layer.cornerCurve = .continuous

        let fieldStack = UIStackView(arrangedSubviews: [server, email, password, code])
        fieldStack.axis = .vertical
        fieldStack.spacing = MobileMetrics.Spacing.item
        fieldStack.translatesAutoresizingMaskIntoConstraints = false
        formCard.addSubview(fieldStack)
        NSLayoutConstraint.activate([
            fieldStack.topAnchor.constraint(equalTo: formCard.topAnchor, constant: MobileMetrics.Spacing.section),
            fieldStack.leadingAnchor.constraint(equalTo: formCard.leadingAnchor, constant: MobileMetrics.Spacing.section),
            fieldStack.trailingAnchor.constraint(equalTo: formCard.trailingAnchor, constant: -MobileMetrics.Spacing.section),
            fieldStack.bottomAnchor.constraint(equalTo: formCard.bottomAnchor, constant: -MobileMetrics.Spacing.section),
        ])

        var bioConfig = UIButton.Configuration.filled()
        bioConfig.title = L10n("auth.unlock_with_biometric_fmt", biometricLabel())
        bioConfig.image = UIImage(systemName: biometricSymbol())
        bioConfig.imagePadding = MobileMetrics.Spacing.sm
        bioConfig.cornerStyle = .large
        bioConfig.buttonSize = .large
        biometricButton.configuration = bioConfig
        biometricButton.addTarget(self, action: #selector(unlockWithBiometrics), for: .touchUpInside)

        var pinConfig = UIButton.Configuration.filled()
        pinConfig.title = L10n("auth.unlock_with_pin")
        pinConfig.image = UIImage(systemName: "lock.open.fill")
        pinConfig.imagePadding = MobileMetrics.Spacing.sm
        pinConfig.cornerStyle = .large
        pinConfig.buttonSize = .large
        pinUnlockButton.configuration = pinConfig
        pinUnlockButton.addTarget(self, action: #selector(unlockWithPIN), for: .touchUpInside)

        pinCard.backgroundColor = .secondarySystemGroupedBackground
        pinCard.layer.cornerRadius = MobileMetrics.Radius.card
        pinCard.layer.cornerCurve = .continuous
        let pinStack = UIStackView(arrangedSubviews: [pinField, pinUnlockButton])
        pinStack.axis = .vertical
        pinStack.spacing = MobileMetrics.Spacing.item
        pinStack.translatesAutoresizingMaskIntoConstraints = false
        pinCard.addSubview(pinStack)
        NSLayoutConstraint.activate([
            pinStack.topAnchor.constraint(equalTo: pinCard.topAnchor, constant: MobileMetrics.Spacing.section),
            pinStack.leadingAnchor.constraint(equalTo: pinCard.leadingAnchor, constant: MobileMetrics.Spacing.section),
            pinStack.trailingAnchor.constraint(equalTo: pinCard.trailingAnchor, constant: -MobileMetrics.Spacing.section),
            pinStack.bottomAnchor.constraint(equalTo: pinCard.bottomAnchor, constant: -MobileMetrics.Spacing.section),
        ])

        var manualConfig = UIButton.Configuration.plain()
        manualConfig.title = L10n("auth.enter_master_password")
        manualConfig.buttonSize = .medium
        manualToggleButton.configuration = manualConfig
        manualToggleButton.addTarget(self, action: #selector(toggleManualSignIn), for: .touchUpInside)

        var signInConfig = UIButton.Configuration.filled()
        signInConfig.title = L10n("auth.sign_in_with_master_password")
        signInConfig.cornerStyle = .large
        signInConfig.buttonSize = .large
        signInButton.configuration = signInConfig
        signInButton.addTarget(self, action: #selector(signIn), for: .touchUpInside)

        var cancelConfig = UIButton.Configuration.plain()
        cancelConfig.title = L10n("common.cancel")
        cancelConfig.buttonSize = .medium
        let cancel = UIButton(configuration: cancelConfig)
        cancel.addTarget(self, action: #selector(cancelRequest), for: .touchUpInside)

        let stack = UIStackView(arrangedSubviews: [
            headerRow,
            origin,
            accountBadge,
            status,
            biometricButton,
            pinCard,
            manualToggleButton,
            formCard,
            signInButton,
            searchField,
            choices,
            proof,
            cancel,
        ])
        stack.axis = .vertical
        stack.spacing = MobileMetrics.Spacing.section

        let scroll = UIScrollView()
        scroll.keyboardDismissMode = .interactive
        for element in [scroll, stack] { element.translatesAutoresizingMaskIntoConstraints = false }
        view.addSubview(scroll)
        scroll.addSubview(stack)
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: safe.topAnchor),
            scroll.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor),
            stack.topAnchor.constraint(equalTo: scroll.contentLayoutGuide.topAnchor, constant: MobileMetrics.Spacing.screen),
            stack.leadingAnchor.constraint(equalTo: scroll.contentLayoutGuide.leadingAnchor, constant: MobileMetrics.Spacing.screen),
            stack.trailingAnchor.constraint(equalTo: scroll.contentLayoutGuide.trailingAnchor, constant: -MobileMetrics.Spacing.screen),
            stack.bottomAnchor.constraint(equalTo: scroll.contentLayoutGuide.bottomAnchor, constant: -MobileMetrics.Spacing.screen),
            stack.widthAnchor.constraint(equalTo: scroll.frameLayoutGuide.widthAnchor, constant: -MobileMetrics.Spacing.screenDouble),
        ])
        updateControls()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        maybeAutoPromptBiometrics()
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        if !isCompletingRequest {
            invalidate()
        }
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let prioritized = CredentialIdentityIndexer.prioritizedServiceIdentifiers(serviceIdentifiers)
        prepare(CredentialProviderRequest(services: prioritized))
    }

    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let prioritized = CredentialIdentityIndexer.prioritizedServiceIdentifiers(serviceIdentifiers)
        prepare(CredentialProviderRequest(oneTimeCodeServices: prioritized))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                        requestParameters: ASPasskeyCredentialRequestParameters) {
        prepare(CredentialProviderRequest(parameters: requestParameters))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        requestGeneration &+= 1
        didFinishRequest = false
        isCompletingRequest = false
        guard let record = credentialIdentity.recordIdentifier.flatMap(UUID.init(uuidString:)) else {
            stop(.credentialIdentityNotFound)
            return
        }
        prepare(CredentialProviderRequest(services: [credentialIdentity.serviceIdentifier], recordID: record),
                directSelection: true)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        prepare(CredentialProviderRequest(systemRequest: credentialRequest), directSelection: true)
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        prepare(CredentialProviderRequest(registrationRequest: registrationRequest))
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        requestGeneration &+= 1
        didFinishRequest = false
        isCompletingRequest = false
        guard let record = credentialIdentity.recordIdentifier.flatMap(UUID.init(uuidString:)),
              let passwordRequest = CredentialProviderRequest(services: [credentialIdentity.serviceIdentifier],
                                                              recordID: record) else {
            stop(.credentialIdentityNotFound)
            return
        }
        guard let current = session else {
            stop(.userInteractionRequired)
            return
        }
        let generation = requestGeneration
        let verified = biometricVerified
        Task {
            do {
                let matches = try await passwordRequest.choices(in: current)
                guard generation == requestGeneration else { return }
                guard let match = matches.first, matches.count == 1, !match.requiresPassword else {
                    stop(.userInteractionRequired)
                    return
                }
                let response = try await passwordRequest.response(
                    in: current,
                    for: match,
                    password: "",
                    biometricVerified: verified
                )
                guard generation == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = true
                let cleanup = invalidate()
                let cleanupGeneration = requestGeneration
                await cleanup?.value
                guard cleanupGeneration == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = false
                didFinishRequest = true
                response.complete(in: extensionContext)
            } catch {
                guard generation == requestGeneration else { return }
                stop(.userInteractionRequired)
            }
        }
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        requestGeneration &+= 1
        didFinishRequest = false
        isCompletingRequest = false
        if #available(iOS 18.0, *), credentialRequest.type == .oneTimeCode {
            provideOneTimeCodeWithoutUserInteraction(for: credentialRequest)
            return
        }
        if credentialRequest.type == .password,
           let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity {
            provideCredentialWithoutUserInteraction(for: identity)
            return
        }
        stop(.userInteractionRequired)
    }

    @available(iOS 18.0, *)
    private func provideOneTimeCodeWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        guard let otpRequest = CredentialProviderRequest(systemRequest: credentialRequest) else {
            stop(.credentialIdentityNotFound)
            return
        }
        guard let current = session else {
            stop(.userInteractionRequired)
            return
        }
        let generation = requestGeneration
        let verified = biometricVerified
        Task {
            do {
                let matches = try await otpRequest.choices(in: current)
                guard generation == requestGeneration else { return }
                guard let match = matches.first, matches.count == 1, !match.requiresPassword else {
                    stop(.userInteractionRequired)
                    return
                }
                let response = try await otpRequest.response(
                    in: current,
                    for: match,
                    password: "",
                    biometricVerified: verified
                )
                guard generation == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = true
                let cleanup = invalidate()
                let cleanupGeneration = requestGeneration
                await cleanup?.value
                guard cleanupGeneration == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = false
                didFinishRequest = true
                response.complete(in: extensionContext)
            } catch {
                guard generation == requestGeneration else { return }
                stop(.userInteractionRequired)
            }
        }
    }

    private func prepare(_ request: CredentialProviderRequest?, directSelection: Bool = false) {
        isCompletingRequest = false
        invalidate()
        didFinishRequest = false
        guard let request, let label = request.label else {
            stop(.credentialIdentityNotFound)
            return
        }
        self.request = request
        self.isDirectCredentialSelection = directSelection
        self.didAutoPromptBiometrics = false
        self.showManualSignIn = false
        self.cachedAccount = nil
        origin.text = L10n("autofill.requested_for_fmt", label)
        status.text = nil
        if isViewLoaded { updateControls() }
        probeOfflineAccount(for: request)
    }

    private func probeOfflineAccount(for request: CredentialProviderRequest) {
        let generation = requestGeneration
        Task {
            guard let location = try? request.sessionDirectory() else { return }
            let probe = VaultSession(stateDirectory: location.url)
            var probeError: Error?
            var result: VaultSession.OfflineAccountProbe?
            do {
                result = try await probe.probeOfflineMetadata()
            } catch {
                probeError = error
            }
            await probe.lock()
            if location.removeOnClose {
                try? FileManager.default.removeItem(at: location.url)
            }
            guard generation == requestGeneration else { return }
            if let pilotError = probeError as? PilotError, pilotError == .storeInUse {
                self.status.text = pilotError.localizedDescription
            }
            let cached = result?.account
            self.cachedAccount = cached
            self.pinEnrolled = result?.pinEnrolled ?? false
            if let length = result?.pinLength {
                self.pinLength = length
            }
            if let cached {
                let host = URL(string: cached.server)?.host ?? cached.server
                self.accountBadge.text = cached.server.hasPrefix("local://")
                    ? L10n("auth.local.label_fmt", cached.email)
                    : "\(cached.email) · \(host)"
            } else {
                self.accountBadge.text = nil
            }
            if isViewLoaded {
                updateControls()
                if view.window != nil {
                    maybeAutoPromptBiometrics()
                }
            }
        }
    }

    private func maybeAutoPromptBiometrics() {
        guard cachedAccount != nil,
              !didAutoPromptBiometrics,
              !busy,
              session == nil,
              request != nil,
              !showManualSignIn,
              canEvaluateBiometrics() else { return }
        didAutoPromptBiometrics = true
        unlockWithBiometrics()
    }

    @objc private func toggleManualSignIn() {
        showManualSignIn.toggle()
        updateControls()
        if showManualSignIn {
            password.becomeFirstResponder()
        }
    }

    @objc private func fieldsChanged() {
        updateControls()
    }

    @objc private func pinFieldChanged() {
        let digits = PINUnlockCrypto.filterDigits(pinField.text ?? "", length: pinLength)
        if digits != pinField.text {
            pinField.text = digits
        }
        updateControls()
        if PINUnlockCrypto.isValidPIN(digits, length: pinLength), !busy, session == nil, pinEnrolled {
            unlockWithPIN()
        }
    }

    @objc private func unlockWithPIN() {
        guard !busy, session == nil, let request, pinEnrolled else { return }
        let entered = PINUnlockCrypto.filterDigits(pinField.text ?? "", length: pinLength)
        guard PINUnlockCrypto.isValidPIN(entered, length: pinLength) else {
            status.text = L10n("auth.pin_numeric_error_fmt", pinLength.rawValue)
            updateControls()
            return
        }
        pinField.text = ""
        guard let location = try? request.sessionDirectory() else { stop(.failed); return }
        let work = location.url
        let current = VaultSession(stateDirectory: work)
        session = current
        directory = location.removeOnClose ? work : nil
        busy = true
        status.text = L10n("autofill.status.unlocking_pin")
        updateControls()
        let generation = requestGeneration
        Task {
            do {
                _ = try await current.restore()
                let presentation = try await current.unlockWithPIN(entered)
                let matches = try await request.choices(in: current)
                let eligibleFallback = try await eligibleFallbackItems(in: current)
                guard generation == requestGeneration else { return }
                handleUnlocked(presentation: presentation, matches: matches, eligibleFallback: eligibleFallback)
            } catch {
                let updatedPIN = await current.pinState()
                guard generation == requestGeneration else { return }
                pinEnrolled = updatedPIN.enrolled
                if let length = updatedPIN.length {
                    pinLength = length
                }
                invalidate(keepRequest: true)
                if !pinEnrolled {
                    showManualSignIn = true
                }
                status.text = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                updateControls()
            }
        }
    }

    @objc private func searchQueryChanged() {
        guard searchingAll else { return }
        renderFallbackSearchResults()
    }

    @objc private func unlockWithBiometrics() {
        guard !busy, session == nil, let request else { return }
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            status.text = authError?.localizedDescription ?? L10n("auth.biometrics.unavailable")
            showManualSignIn = true
            updateControls()
            return
        }
        busy = true
        status.text = L10n("auth.biometrics.verifying_fmt", biometricLabel(for: context))
        updateControls()
        let generation = requestGeneration
        let reason = L10n("auth.biometrics.autofill_reason")
        Task {
            do {
                let verified = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
                guard generation == requestGeneration else { return }
                guard verified else {
                    busy = false
                    status.text = L10n("auth.biometrics.failed")
                    updateControls()
                    return
                }
                guard let location = try? request.sessionDirectory() else { stop(.failed); return }
                let work = location.url
                let current = VaultSession(stateDirectory: work)
                session = current
                directory = location.removeOnClose ? work : nil
                _ = try await current.restore()
                let presentation = try await current.unlockWithTouchID()
                biometricVerified = true
                let matches = try await request.choices(in: current)
                let eligibleFallback = try await eligibleFallbackItems(in: current)
                guard generation == requestGeneration else { return }
                handleUnlocked(presentation: presentation, matches: matches, eligibleFallback: eligibleFallback)
            } catch {
                guard generation == requestGeneration else { return }
                invalidate(keepRequest: true)
                showManualSignIn = !pinEnrolled
                status.text = error.localizedDescription
                updateControls()
            }
        }
    }

    @objc private func signIn() {
        guard !busy, session == nil, let request, let secret = password.text, !secret.isEmpty else { return }
        let usingCachedAccount = cachedAccount != nil
        let endpoint = server.text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let account = email.text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let authenticator = code.text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !usingCachedAccount && (endpoint.isEmpty || account.isEmpty) { return }
        password.text = ""
        code.text = ""
        let work: URL
        let removeOnClose: Bool
        let isPasskeyRegistration: Bool
        if case .registerPasskey = request {
            isPasskeyRegistration = true
        } else {
            isPasskeyRegistration = false
        }
        if usingCachedAccount || isPasskeyRegistration {
            guard let location = try? request.sessionDirectory() else { stop(.failed); return }
            work = location.url
            removeOnClose = location.removeOnClose
        } else {
            work = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-provider-\(UUID())")
            removeOnClose = true
        }
        let current = VaultSession(stateDirectory: work)
        session = current
        directory = removeOnClose ? work : nil
        busy = true
        status.text = L10n("autofill.status.opening")
        updateControls()
        let generation = requestGeneration
        Task {
            do {
                let presentation: VaultPresentation
                if usingCachedAccount {
                    _ = try await current.restore()
                    presentation = try await current.unlock(password: secret)
                } else {
                    presentation = try await current.signIn(
                        server: endpoint,
                        email: account,
                        password: secret,
                        code: authenticator,
                        offline: false
                    )
                }
                let matches = try await request.choices(in: current)
                let eligibleFallback = try await eligibleFallbackItems(in: current)
                guard generation == requestGeneration else { return }
                handleUnlocked(presentation: presentation, matches: matches, eligibleFallback: eligibleFallback)
            } catch {
                guard generation == requestGeneration else { return }
                invalidate(keepRequest: true)
                showManualSignIn = !pinEnrolled
                status.text = error.localizedDescription
                updateControls()
            }
        }
    }

    private func eligibleFallbackItems(in session: VaultSession) async throws -> [ItemSummary] {
        if case .oneTimeCode = request {
            return try await session.providerEligibleOneTimeCodeLogins()
        }
        return try await session.providerEligibleLogins()
    }

    private func handleUnlocked(
        presentation: VaultPresentation,
        matches: [CredentialProviderChoice],
        eligibleFallback: [ItemSummary]
    ) {
        itemSummaries = Dictionary(presentation.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        allLoginItems = eligibleFallback

        if isDirectCredentialSelection, matches.count == 1, !matches[0].requiresPassword {
            busy = false
            fill(matches[0], password: "")
            return
        }

        busy = false
        if matches.isEmpty {
            if canUseSearchAllFallback && !allLoginItems.isEmpty {
                searchingAll = true
                searchField.text = ""
                status.text = L10n("autofill.status.no_exact_match")
                renderFallbackSearchResults()
            } else {
                invalidate(keepRequest: true)
                status.text = L10n("autofill.status.no_matches")
            }
        } else {
            searchingAll = false
            showChoices(matches)
            status.text = L10n("autofill.status.choose_item")
        }
        updateControls()
    }

    private var canUseSearchAllFallback: Bool {
        guard let request else { return false }
        switch request {
        case .password, .oneTimeCode: return true
        case .passkey, .registerPasskey: return false
        }
    }

    private func subtitle(for candidate: CredentialProviderChoice) -> String? {
        let itemID: UUID?
        switch candidate.selection {
        case .password(let selected): itemID = selected.id
        case .oneTimeCode(let selected): itemID = selected.id
        case .passkey(_, let id, _): itemID = id
        case .registerPasskey(let id): itemID = id
        }
        guard let itemID, let summary = itemSummaries[itemID] else { return nil }
        if let user = summary.subtitle, !user.isEmpty { return user }
        if let host = summary.host, !host.isEmpty { return host }
        return nil
    }

    private func clearChoices() {
        for subview in choices.arrangedSubviews {
            choices.removeArrangedSubview(subview)
            subview.removeFromSuperview()
        }
    }

    private func makeCredentialButton(
        title: String,
        subtitle: String?,
        requiresPassword: Bool,
        action: @escaping () -> Void
    ) -> UIButton {
        var config = UIButton.Configuration.filled()
        config.baseBackgroundColor = .secondarySystemGroupedBackground
        config.baseForegroundColor = .label
        config.title = title
        if let subtitle, !subtitle.isEmpty {
            config.subtitle = subtitle
            config.subtitleTextAttributesTransformer = UIConfigurationTextAttributesTransformer { incoming in
                var out = incoming
                out.font = .preferredFont(forTextStyle: .footnote)
                out.foregroundColor = .secondaryLabel
                return out
            }
        }
        config.image = UIImage(systemName: requiresPassword ? "lock.shield.fill" : "key.fill")
        config.imagePadding = MobileMetrics.Spacing.item
        config.cornerStyle = .large
        config.contentInsets = NSDirectionalEdgeInsets(
            top: MobileMetrics.Spacing.md,
            leading: MobileMetrics.Spacing.lg,
            bottom: MobileMetrics.Spacing.md,
            trailing: MobileMetrics.Spacing.lg
        )
        let button = UIButton(configuration: config)
        button.contentHorizontalAlignment = .leading
        button.heightAnchor.constraint(greaterThanOrEqualToConstant: MobileMetrics.Control.providerButtonMinHeight).isActive = true
        button.addAction(UIAction { _ in action() }, for: .touchUpInside)
        return button
    }

    private func showChoices(_ candidates: [CredentialProviderChoice]) {
        clearChoices()
        for candidate in candidates {
            let button = makeCredentialButton(
                title: candidate.label,
                subtitle: subtitle(for: candidate),
                requiresPassword: candidate.requiresPassword
            ) { [weak self] in
                self?.choose(candidate)
            }
            choices.addArrangedSubview(button)
        }

        if canUseSearchAllFallback && !allLoginItems.isEmpty {
            var searchAllConfig = UIButton.Configuration.plain()
            searchAllConfig.title = L10n("autofill.search_all_items")
            searchAllConfig.image = UIImage(systemName: "magnifyingglass")
            searchAllConfig.imagePadding = MobileMetrics.Spacing.tight
            searchAllConfig.buttonSize = .medium
            let searchAllButton = UIButton(configuration: searchAllConfig)
            searchAllButton.addAction(UIAction { [weak self] _ in
                guard let self else { return }
                self.searchingAll = true
                self.selected = nil
                self.selectedFallbackItem = nil
                self.searchField.text = ""
                self.status.text = L10n("autofill.status.search_all")
                self.renderFallbackSearchResults()
                self.updateControls()
                self.searchField.becomeFirstResponder()
            }, for: .touchUpInside)
            choices.addArrangedSubview(searchAllButton)
        }
    }

    private func renderFallbackSearchResults() {
        clearChoices()
        let rawQuery = (searchField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let filtered: [ItemSummary]
        if let session {
            let response = session.omniSearch(
                OmniSearchRequest(
                    query: rawQuery,
                    scope: OmniSearchScope(kind: "login"),
                    limit: 25
                )
            )
            let byID = Dictionary(allLoginItems.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let ranked = response.hits.compactMap { $0.uuid.flatMap { byID[$0] } }
            filtered = ranked.isEmpty && rawQuery.isEmpty ? Array(allLoginItems.prefix(25)) : ranked
        } else if rawQuery.isEmpty {
            filtered = Array(allLoginItems.prefix(25))
        } else {
            filtered = Array(ItemSummary.matching(rawQuery, in: allLoginItems).prefix(25))
        }

        if filtered.isEmpty {
            let emptyLabel = UILabel()
            emptyLabel.text = L10n("autofill.status.no_search_match_fmt", searchField.text ?? "")
            emptyLabel.font = .preferredFont(forTextStyle: .footnote)
            emptyLabel.textColor = .secondaryLabel
            emptyLabel.textAlignment = .center
            choices.addArrangedSubview(emptyLabel)
            return
        }

        for item in filtered {
            let secondary = [item.subtitle, item.host]
                .compactMap { value -> String? in
                    guard let value, !value.isEmpty else { return nil }
                    return value
                }
                .joined(separator: " · ")
            let button = makeCredentialButton(
                title: item.name,
                subtitle: secondary,
                requiresPassword: item.reprompt
            ) { [weak self] in
                self?.chooseFallbackItem(item)
            }
            choices.addArrangedSubview(button)
        }
    }

    private func choose(_ candidate: CredentialProviderChoice) {
        guard !busy else { return }
        selectedFallbackItem = nil
        if !candidate.requiresPassword {
            fill(candidate, password: "")
            return
        }
        selected = candidate
        proof.text = ""
        status.text = L10n("autofill.status.confirm_protected_fmt", candidate.label)
        appendConfirmButton()
        updateControls()
        proof.becomeFirstResponder()
    }

    private func chooseFallbackItem(_ item: ItemSummary) {
        guard !busy else { return }
        selected = nil
        if !item.reprompt {
            fillFallbackItem(item, password: "")
            return
        }
        selectedFallbackItem = item
        proof.text = ""
        status.text = L10n("autofill.status.confirm_protected_fmt", item.name)
        appendConfirmButton()
        updateControls()
        proof.becomeFirstResponder()
    }

    private func appendConfirmButton() {
        if let confirm = choices.arrangedSubviews.last, confirm.tag == 1 {
            confirm.removeFromSuperview()
        }
        var confirmConfig = UIButton.Configuration.filled()
        confirmConfig.title = request?.actionTitle ?? L10n("autofill.fill_password")
        confirmConfig.cornerStyle = .large
        confirmConfig.buttonSize = .large
        let confirm = UIButton(configuration: confirmConfig)
        confirm.tag = 1
        confirm.addTarget(self, action: #selector(confirmFill), for: .touchUpInside)
        choices.addArrangedSubview(confirm)
    }

    @objc private func confirmFill() {
        guard let entered = proof.text, !entered.isEmpty else { return }
        proof.text = ""
        if let selected {
            fill(selected, password: entered)
        } else if let selectedFallbackItem {
            fillFallbackItem(selectedFallbackItem, password: entered)
        }
    }

    private func fill(_ candidate: CredentialProviderChoice, password: String) {
        guard !busy, let session, let request else { return }
        let generation = requestGeneration
        let verified = candidate.requiresPassword ? false : biometricVerified
        busy = true
        updateControls()
        Task {
            do {
                let response = try await request.response(
                    in: session,
                    for: candidate,
                    password: password,
                    biometricVerified: verified
                )
                guard generation == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = true
                let cleanup = invalidate()
                let cleanupGeneration = requestGeneration
                await cleanup?.value
                guard cleanupGeneration == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = false
                didFinishRequest = true
                response.complete(in: extensionContext)
            } catch {
                guard generation == requestGeneration else { return }
                busy = false
                status.text = error.localizedDescription
                updateControls()
            }
        }
    }

    private func fillFallbackItem(_ item: ItemSummary, password: String) {
        guard !busy, let session else { return }
        let generation = requestGeneration
        busy = true
        updateControls()
        Task {
            do {
                let fillingOneTimeCode: Bool
                if case .oneTimeCode = request {
                    fillingOneTimeCode = true
                } else {
                    fillingOneTimeCode = false
                }
                let proof: String? = password.isEmpty ? nil : password
                let resolvedUsername: String
                let resolvedSecret: String
                if fillingOneTimeCode {
                    resolvedUsername = ""
                    resolvedSecret = try await session.revealProviderFallbackOneTimeCode(
                        item: item.id,
                        passwordProof: proof
                    )
                } else {
                    let cred = try await session.revealProviderFallbackPassword(
                        item: item.id,
                        passwordProof: proof
                    )
                    resolvedUsername = cred.username
                    resolvedSecret = cred.password
                }
                guard generation == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = true
                let cleanup = invalidate()
                let cleanupGeneration = requestGeneration
                await cleanup?.value
                guard cleanupGeneration == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = false
                didFinishRequest = true
                if #available(iOS 18.0, *), fillingOneTimeCode {
                    extensionContext.completeOneTimeCodeRequest(
                        using: ASOneTimeCodeCredential(code: resolvedSecret),
                        completionHandler: nil
                    )
                } else {
                    extensionContext.completeRequest(
                        withSelectedCredential: ASPasswordCredential(user: resolvedUsername, password: resolvedSecret),
                        completionHandler: nil
                    )
                }
            } catch {
                guard generation == requestGeneration else { return }
                busy = false
                status.text = error.localizedDescription
                updateControls()
            }
        }
    }

    private func updateControls() {
        let unlocked = session != nil
        let choosing = unlocked || !choices.arrangedSubviews.isEmpty
        let biometricsAvailable = canEvaluateBiometrics()
        let hasCachedAccount = cachedAccount != nil
        let showPINUnlock = !choosing && hasCachedAccount && pinEnrolled && !showManualSignIn
        let hideFormBehindQuickUnlock = !choosing && hasCachedAccount && (biometricsAvailable || pinEnrolled) && !showManualSignIn

        accountBadge.isHidden = !hasCachedAccount || (accountBadge.text?.isEmpty ?? true)
        biometricButton.isHidden = choosing || !biometricsAvailable || !hasCachedAccount
        biometricButton.isEnabled = !busy && request != nil && session == nil

        pinCard.isHidden = !showPINUnlock
        pinField.placeholder = L10n("auth.enter_pin_fmt", pinLength.rawValue)
        pinField.accessibilityLabel = L10n("auth.enter_pin_fmt", pinLength.rawValue)
        pinField.isEnabled = !busy
        let hasValidPIN = PINUnlockCrypto.isValidPIN(pinField.text ?? "", length: pinLength)
        pinUnlockButton.isEnabled = !busy && request != nil && session == nil && pinEnrolled && hasValidPIN

        manualToggleButton.isHidden = !hideFormBehindQuickUnlock
        manualToggleButton.isEnabled = !busy && request != nil && session == nil

        formCard.isHidden = choosing || hideFormBehindQuickUnlock
        server.isHidden = hasCachedAccount
        email.isHidden = hasCachedAccount
        code.isHidden = hasCachedAccount
        for field in [server, email, password, code] {
            field.isEnabled = !busy
        }

        signInButton.isHidden = choosing || hideFormBehindQuickUnlock
        if var config = signInButton.configuration {
            config.title = hasCachedAccount ? L10n("auth.unlock_with_master_password") : L10n("auth.sign_in_with_master_password")
            signInButton.configuration = config
        }
        let hasPassword = !(password.text ?? "").isEmpty
        let hasServer = !(server.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasEmail = !(email.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let canSubmit = hasCachedAccount ? hasPassword : (hasServer && hasEmail && hasPassword)
        signInButton.isEnabled = !busy && request != nil && session == nil && canSubmit

        searchField.isHidden = !searchingAll || !unlocked
        searchField.isEnabled = !busy

        for case let button as UIButton in choices.arrangedSubviews {
            if button.tag == 1 {
                button.isEnabled = !busy && !(proof.text ?? "").isEmpty
            } else {
                button.isEnabled = !busy
            }
        }
        proof.isHidden = (selected == nil && selectedFallbackItem == nil)
        proof.isEnabled = !busy
    }

    private func biometricLabel(for context: LAContext = LAContext()) -> String {
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return L10n("auth.biometrics.generic")
        }
    }

    private func biometricSymbol(for context: LAContext = LAContext()) -> String {
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .faceID: return "faceid"
        case .touchID: return "touchid"
        case .opticID: return "opticid"
        default: return "lock.open.fill"
        }
    }

    private func canEvaluateBiometrics() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    private func configure(_ field: UITextField, prompt: String, keyboard: UIKeyboardType = .default, secret: Bool = false) {
        field.placeholder = prompt
        field.accessibilityLabel = prompt
        field.borderStyle = .roundedRect
        field.backgroundColor = .tertiarySystemGroupedBackground
        field.keyboardType = keyboard
        field.isSecureTextEntry = secret
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.heightAnchor.constraint(greaterThanOrEqualToConstant: 44).isActive = true
        field.addTarget(self, action: #selector(fieldsChanged), for: .editingChanged)

        if secret {
            let toggle = UIButton(type: .system)
            toggle.frame = CGRect(x: 0, y: 0, width: 44, height: 44)
            toggle.tintColor = .secondaryLabel
            toggle.setImage(UIImage(systemName: "eye"), for: .normal)
            toggle.accessibilityLabel = L10n("item.action.show_field_fmt", prompt)
            toggle.addAction(UIAction { [weak field, weak toggle] _ in
                guard let field, let toggle else { return }
                let wasFirstResponder = field.isFirstResponder
                field.isSecureTextEntry.toggle()
                let showing = !field.isSecureTextEntry
                toggle.setImage(UIImage(systemName: showing ? "eye.slash" : "eye"), for: .normal)
                toggle.accessibilityLabel = showing ? L10n("item.action.hide_field_fmt", prompt) : L10n("item.action.show_field_fmt", prompt)
                if wasFirstResponder {
                    let current = field.text
                    field.text = ""
                    field.text = current
                }
            }, for: .touchUpInside)
            field.rightView = toggle
            field.rightViewMode = .always
        }
    }

    @objc private func cancelRequest() {
        stop(.userCanceled)
    }

    private func stop(_ code: ASExtensionError.Code) {
        guard !didFinishRequest else { return }
        if let cleanup = invalidate() {
            isCompletingRequest = true
            let cleanupGeneration = requestGeneration
            Task { @MainActor in
                await cleanup.value
                guard cleanupGeneration == requestGeneration, !didFinishRequest else { return }
                isCompletingRequest = false
                didFinishRequest = true
                extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
            }
        } else {
            isCompletingRequest = false
            didFinishRequest = true
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
        }
    }

    @discardableResult
    private func invalidate(keepRequest: Bool = false) -> Task<Void, Never>? {
        requestGeneration &+= 1
        if !keepRequest {
            request = nil
            origin.text = nil
            accountBadge.text = nil
            cachedAccount = nil
            pinEnrolled = false
            showManualSignIn = false
            isDirectCredentialSelection = false
            didAutoPromptBiometrics = false
        }
        let previous = session
        let work = directory
        session = nil
        directory = nil
        selected = nil
        selectedFallbackItem = nil
        searchingAll = false
        itemSummaries = [:]
        allLoginItems = []
        biometricVerified = false
        busy = false
        for field in [password, code, pinField, proof, searchField] { field.text = "" }
        clearChoices()
        if previous == nil && work == nil {
            return cleanupTask
        }
        let prior = cleanupTask
        let task = Task {
            await prior?.value
            if let previous {
                await previous.lock()
            }
            if let work { try? FileManager.default.removeItem(at: work) }
        }
        cleanupTask = task
        return task
    }
}
