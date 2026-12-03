import AppKit
import AuthenticationServices
import Foundation
import LocalAuthentication

final class ProviderViewController: ASCredentialProviderViewController {
    private let server = NSTextField(string: "")
    private let email = NSTextField(string: "")
    private let password = NSSecureTextField(string: "")
    private let otp = NSTextField(string: "")
    private let proof = NSSecureTextField(string: "")
    private let status = NSTextField(wrappingLabelWithString: "")
    private let origin = NSTextField(wrappingLabelWithString: "")
    private let choices = NSPopUpButton()
    private let touchIDButton = NSButton(title: "Unlock with Touch ID", target: nil, action: nil)
    private let signInButton = NSButton(title: "Sign in", target: nil, action: nil)
    private let fillButton = NSButton(title: "Fill password", target: nil, action: nil)
    private var request: CredentialProviderRequest?
    private var matches: [CredentialProviderChoice] = []
    private var session: VaultSession?
    private var directory: URL?
    private var generation: UInt64 = 0
    private var biometricVerified = false

    override func loadView() {
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 370))
        let heading = NSTextField(labelWithString: "Claviger")
        heading.font = .systemFont(ofSize: 23, weight: .semibold)
        server.placeholderString = "HTTPS Vaultwarden server"
        email.placeholderString = "Email"
        password.placeholderString = "Master password"
        otp.placeholderString = "Authenticator code (if required)"
        proof.placeholderString = "Master password for this protected item"
        touchIDButton.target = self
        touchIDButton.action = #selector(unlockWithBiometrics)
        signInButton.target = self
        signInButton.action = #selector(signIn)
        signInButton.keyEquivalent = "\r"
        fillButton.target = self
        fillButton.action = #selector(fill)
        choices.target = self
        choices.action = #selector(updateProof)
        let cancelButton = NSButton(title: "Cancel", target: self, action: #selector(cancel))
        let buttons = NSStackView(views: [cancelButton, touchIDButton, signInButton, fillButton])
        buttons.orientation = .horizontal
        let stack = NSStackView(views: [heading, origin, server, email, password, otp, choices, proof, status, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 9
        stack.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: container.topAnchor, constant: 24),
            stack.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -24),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: container.bottomAnchor, constant: -20),
        ] + [server, email, password, otp, choices, proof, status, origin].map {
            $0.widthAnchor.constraint(equalTo: stack.widthAnchor)
        })
        view = container
        refreshControls()
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        prepare(CredentialProviderRequest(services: serviceIdentifiers))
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
    }

    @objc private func signIn() {
        guard session == nil, let request, !password.stringValue.isEmpty else { return }
        let endpoint = server.stringValue
        let login = email.stringValue
        let secret = password.stringValue
        let code = otp.stringValue
        password.stringValue = ""
        otp.stringValue = ""
        signInButton.isEnabled = false
        status.stringValue = "Opening vault…"
        let revision = generation
        guard let location = try? request.sessionDirectory() else { stop(.failed); return }
        let work = location.url
        let current = VaultSession(stateDirectory: work)
        directory = location.removeOnClose ? work : nil
        session = current
        Task {
            do {
                _ = try await current.signIn(server: endpoint, email: login, password: secret, code: code, offline: false)
                let results = try await request.choices(in: current)
                guard revision == generation else { return }
                matches = results
                if matches.isEmpty {
                    invalidate(keepRequest: true)
                    status.stringValue = "No vault credentials match this request."
                } else {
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
            } catch {
                guard revision == generation else { return }
                invalidate(keepRequest: true)
                status.stringValue = error.localizedDescription
                refreshControls()
            }
        }
    }

    @objc private func unlockWithBiometrics() {
        guard session == nil, let request else { return }
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) else {
            status.stringValue = authError?.localizedDescription ?? "Biometric authentication is unavailable."
            refreshControls()
            return
        }
        touchIDButton.isEnabled = false
        signInButton.isEnabled = false
        status.stringValue = "Verifying with \(biometricLabel(for: context))…"
        let revision = generation
        let reason = "Unlock Claviger to fill credentials"
        Task {
            do {
                let verified = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
                guard revision == generation else { return }
                guard verified else {
                    status.stringValue = "Biometric verification was not completed."
                    refreshControls()
                    return
                }
                guard let location = try? request.sessionDirectory() else { stop(.failed); return }
                let work = location.url
                let current = VaultSession(stateDirectory: work)
                directory = location.removeOnClose ? work : nil
                session = current
                _ = try await current.unlockWithTouchID()
                let results = try await request.choices(in: current)
                guard revision == generation else { return }
                biometricVerified = true
                matches = results
                if matches.isEmpty {
                    invalidate(keepRequest: true)
                    status.stringValue = "No vault credentials match this request."
                } else {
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
            } catch {
                guard revision == generation else { return }
                invalidate(keepRequest: true)
                status.stringValue = error.localizedDescription
                refreshControls()
            }
        }
    }

    private func biometricLabel(for context: LAContext = LAContext()) -> String {
        switch context.biometryType {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        case .opticID: "Optic ID"
        default: "Biometrics"
        }
    }

    private func canEvaluateBiometrics() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    @objc private func fill() {
        guard fillButton.isEnabled, let current = session, let request, let choice = selectedCandidate else { return }
        let entered = proof.stringValue
        proof.stringValue = ""
        let revision = generation
        let verifiedBiometrically = biometricVerified
        fillButton.isEnabled = false
        Task {
            do {
                let response = try await request.response(in: current, for: choice,
                                                          password: entered,
                                                          biometricVerified: verifiedBiometrically)
                guard revision == generation else { return }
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
        proof.isHidden = biometricVerified || selectedCandidate?.requiresPassword != true
    }

    private var selectedCandidate: CredentialProviderChoice? {
        guard let index = choices.selectedItem?.representedObject as? Int, matches.indices.contains(index) else { return nil }
        return matches[index]
    }

    @objc private func cancel() {
        stop(.userCanceled)
    }

    private func stop(_ code: ASExtensionError.Code) {
        invalidate()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private func refreshControls() {
        origin.stringValue = request?.label.map { "Requested for \($0)" } ?? ""
        let selecting = !matches.isEmpty
        let biometricsAvailable = canEvaluateBiometrics()
        for field in [server, email, password, otp] { field.isHidden = selecting }
        touchIDButton.title = "Unlock with \(biometricLabel())"
        touchIDButton.isHidden = selecting || !biometricsAvailable
        touchIDButton.isEnabled = session == nil && request != nil && biometricsAvailable
        signInButton.isHidden = selecting
        signInButton.isEnabled = session == nil && request != nil
        choices.isHidden = !selecting
        fillButton.isHidden = !selecting
        fillButton.isEnabled = selecting
        fillButton.title = request?.actionTitle ?? "Fill password"
        updateProof()
    }

    private func invalidate(keepRequest: Bool = false) {
        generation &+= 1
        biometricVerified = false
        if !keepRequest {
            request = nil
        }
        let oldSession = session
        let oldDirectory = directory
        session = nil
        directory = nil
        matches = []
        if isViewLoaded {
            password.stringValue = ""
            proof.stringValue = ""
            otp.stringValue = ""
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
