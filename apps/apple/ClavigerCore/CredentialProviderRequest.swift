import AuthenticationServices
import Foundation
#if os(macOS)
import Security
#endif

public enum ClavigerAppGroup {
    public static let iosIdentifier = "group.pro.claviger.app"

    #if os(macOS)
    public static func macOSIdentifier() -> String? {
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(
                  task,
                  "com.apple.security.application-groups" as CFString,
                  nil
              ) as? [String],
              !groups.isEmpty else {
            return nil
        }
        return groups.first(where: { $0.contains("pro.claviger") }) ?? groups.first
    }

    public static func macOSContainerURL(fileManager: FileManager = .default) -> URL? {
        guard let identifier = macOSIdentifier() else { return nil }
        return fileManager.containerURL(forSecurityApplicationGroupIdentifier: identifier)
    }

    public static func macOSKeychainAccessGroup() -> String? {
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(
                  task,
                  "keychain-access-groups" as CFString,
                  nil
              ) as? [String],
              !groups.isEmpty else {
            return nil
        }
        return groups.first(where: { $0.contains("pro.claviger") }) ?? groups.first
    }
    #endif
}

enum CredentialProviderRequest: Sendable {
    case password(CredentialTarget, recordID: UUID?)
    case oneTimeCode(CredentialTarget?, recordID: UUID?)
    case passkey(WebsitePasskeyRequest, recordID: UUID?)
    case registerPasskey(WebsitePasskeyRegistrationRequest)

    init?(services: [ASCredentialServiceIdentifier], recordID: UUID? = nil) {
        guard let target = CredentialTarget(systemServices: services) else { return nil }
        self = .password(target, recordID: recordID)
    }

    /// System one-time-code AutoFill. An empty service list still shows every TOTP login.
    init?(oneTimeCodeServices services: [ASCredentialServiceIdentifier], recordID: UUID? = nil) {
        if services.isEmpty {
            self = .oneTimeCode(nil, recordID: recordID)
            return
        }
        guard let target = CredentialTarget(systemServices: services) else { return nil }
        self = .oneTimeCode(target, recordID: recordID)
    }

    init?(registrationRequest: any ASCredentialRequest) {
        guard #available(macOS 15.0, iOS 18.0, *), registrationRequest.type == .passkeyRegistration,
              let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
              Self.validRP(identity.relyingPartyIdentifier), request.clientDataHash.count == 32,
              !identity.userHandle.isEmpty, identity.userHandle.count <= 64,
              !identity.userName.isEmpty, identity.userName.utf8.count <= 256,
              request.supportedAlgorithms.contains(where: { $0.rawValue == -7 })
        else { return nil }
        let excluded = request.excludedCredentials?.map(\.credentialID) ?? []
        guard excluded.count <= 256, excluded.allSatisfy({ (1...1023).contains($0.count) }) else { return nil }
        // The system supplies the relying party. It does not expose the requesting page URL.
        self = .registerPasskey(WebsitePasskeyRegistrationRequest(
            relyingPartyID: identity.relyingPartyIdentifier, origin: "https://\(identity.relyingPartyIdentifier)",
            clientDataHash: request.clientDataHash, userHandle: identity.userHandle,
            userName: identity.userName, userDisplayName: identity.userName, excludedCredentialIDs: excluded))
    }

    init?(parameters: ASPasskeyCredentialRequestParameters) {
        guard Self.validRP(parameters.relyingPartyIdentifier), parameters.clientDataHash.count == 32 else { return nil }
        self = .passkey(WebsitePasskeyRequest(relyingPartyID: parameters.relyingPartyIdentifier,
            allowedCredentialIDs: parameters.allowedCredentials, clientDataHash: parameters.clientDataHash), recordID: nil)
    }

    init?(systemRequest: any ASCredentialRequest) {
        if #available(macOS 15.0, iOS 18.0, *), systemRequest.type == .oneTimeCode {
            guard let identity = systemRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity else { return nil }
            let recordID = identity.recordIdentifier.flatMap(UUID.init(uuidString:))
            guard identity.recordIdentifier == nil || recordID != nil else { return nil }
            self.init(oneTimeCodeServices: [identity.serviceIdentifier], recordID: recordID)
            return
        }
        switch systemRequest.type {
        case .password:
            guard let identity = systemRequest.credentialIdentity as? ASPasswordCredentialIdentity,
                  let id = identity.recordIdentifier.flatMap(UUID.init(uuidString:)) else { return nil }
            self.init(services: [identity.serviceIdentifier], recordID: id)
        case .passkeyAssertion:
            guard let request = systemRequest as? ASPasskeyCredentialRequest,
                  let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
                  Self.validRP(identity.relyingPartyIdentifier),
                  request.clientDataHash.count == 32, !identity.credentialID.isEmpty else { return nil }
            let recordID = identity.recordIdentifier.flatMap(UUID.init(uuidString:))
            guard identity.recordIdentifier == nil || recordID != nil else { return nil }
            self = .passkey(WebsitePasskeyRequest(relyingPartyID: identity.relyingPartyIdentifier,
                allowedCredentialIDs: [identity.credentialID], clientDataHash: request.clientDataHash), recordID: recordID)
        default:
            return nil
        }
    }

    private static func validRP(_ value: String) -> Bool {
        CredentialURI.HTTPSAddress.validHost(value) && value == value.lowercased()
    }

    var label: String? {
        switch self {
        case .password(let target, _): target.serviceLabel
        case .oneTimeCode(let target, _): target?.serviceLabel ?? L10n("autofill.otp_label_lower")
        case .passkey(let request, _): request.relyingPartyID
        case .registerPasskey(let request): request.relyingPartyID
        }
    }

    var actionTitle: String {
        switch self {
        case .password: L10n("autofill.fill_password")
        case .oneTimeCode: L10n("autofill.fill_otp")
        case .passkey: L10n("autofill.use_passkey")
        case .registerPasskey: L10n("autofill.save_passkey")
        }
    }

    static let appGroupIdentifier = ClavigerAppGroup.iosIdentifier

    static func sharedStateDirectory(fileManager: FileManager = .default) -> URL? {
        #if os(iOS)
        if let container = fileManager.containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier) {
            return container.appendingPathComponent("Claviger", isDirectory: true)
        }
        #elseif os(macOS)
        if let groupContainer = ClavigerAppGroup.macOSContainerURL(fileManager: fileManager) {
            #if CLAVIGER_WRITE_BUILD
            return groupContainer.appendingPathComponent("Claviger Vault", isDirectory: true)
            #else
            return groupContainer.appendingPathComponent("Claviger", isDirectory: true)
            #endif
        }
        if let appSupport = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            #if CLAVIGER_WRITE_BUILD
            let preferred = appSupport.appendingPathComponent("Claviger Vault", isDirectory: true)
            let fallback = appSupport.appendingPathComponent("Claviger", isDirectory: true)
            #else
            let preferred = appSupport.appendingPathComponent("Claviger", isDirectory: true)
            let fallback = appSupport.appendingPathComponent("Claviger Vault", isDirectory: true)
            #endif
            if fileManager.fileExists(atPath: preferred.path) {
                return preferred
            }
            if fileManager.fileExists(atPath: fallback.path) {
                return fallback
            }
            return preferred
        }
        #endif
        return nil
    }

    func sessionDirectory() throws -> (url: URL, removeOnClose: Bool) {
        if let shared = Self.sharedStateDirectory() {
            if case .registerPasskey = self {
                return (shared.appendingPathComponent("ClavigerPasskeyRegistration", isDirectory: true), false)
            }
            return (shared, false)
        }
        if case .registerPasskey = self {
            guard let storage = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            else { throw PilotError.storage }
            return (storage.appendingPathComponent("ClavigerPasskeyRegistration", isDirectory: true), false)
        }
        return (FileManager.default.temporaryDirectory.appendingPathComponent("claviger-provider-\(UUID())"), true)
    }

    func choices(in session: VaultSession) async throws -> [CredentialProviderChoice] {
        switch self {
        case .password(let target, let recordID):
            let candidates = try await session.credentialCandidates(for: target)
                .filter { recordID == nil || $0.id == recordID }
                .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
            return CredentialCandidate.labelled(candidates).map {
                CredentialProviderChoice(label: $0.label, selection: .password($0.candidate))
            }
        case .oneTimeCode(let target, let recordID):
            let eligible = try await session.providerEligibleLogins()
            let totpIDs = Set(eligible.filter(\.hasTOTP).map(\.id))
            let candidates: [CredentialCandidate]
            if let target {
                candidates = try await session.credentialCandidates(for: target)
                    .filter { (recordID == nil || $0.id == recordID) && totpIDs.contains($0.id) }
            } else {
                candidates = eligible
                    .filter { $0.hasTOTP && (recordID == nil || $0.id == recordID) }
                    .map { CredentialCandidate(id: $0.id, title: $0.name, requiresPassword: $0.reprompt) }
            }
            let ordered = candidates.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
            return CredentialCandidate.labelled(ordered).map {
                CredentialProviderChoice(label: $0.label, selection: .oneTimeCode($0.candidate))
            }
        case .passkey(let challenge, let recordID):
            let offer = try await session.websitePasskeyOffer(for: challenge)
            let candidates = offer.choices.filter { recordID == nil || $0.itemID == recordID }
            let choices = candidates.compactMap { (item: WebsitePasskeyChoice) -> CredentialProviderChoice? in
                guard let id = item.credentialID else { return nil }
                let label = item.userName.flatMap { $0.isEmpty ? nil : "\(item.title) — \($0)" } ?? item.title
                return CredentialProviderChoice(label: label, selection: .passkey(offer.id, item.itemID, id))
            }.sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
            return CredentialProviderChoice.disambiguated(choices)
        case .registerPasskey(let request):
            switch try await session.websitePasskeyRegistrationTargets(for: request) {
            case .resume(let item):
                return [CredentialProviderChoice(label: "Resume passkey save", selection: .registerPasskey(item))]
            case .available(let candidates):
                let ordered = candidates.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
                let existing = CredentialCandidate.labelled(ordered).map {
                    CredentialProviderChoice(label: $0.label, selection: .registerPasskey($0.candidate.id))
                }
                return [CredentialProviderChoice(label: "Create a passkey-only login", selection: .registerPasskey(nil))] + existing
            }
        }
    }

    func response(in session: VaultSession, for choice: CredentialProviderChoice, password: String,
                  biometricVerified: Bool = false)
        async throws -> CredentialProviderResponse {
        switch (self, choice.selection) {
        case (.password(let target, _), .password(let selected)):
            return .password(try await session.credential(item: selected.id, for: target,
                passwordProof: password, biometricVerified: biometricVerified))
        case (.oneTimeCode(let target, _), .oneTimeCode(let selected)):
            let code = try await session.providerOneTimeCode(item: selected.id, for: target,
                passwordProof: password, biometricVerified: biometricVerified)
            return .oneTimeCode(code)
        case (.passkey(let challenge, _), .passkey(let offer, let item, let id)):
            let assertion = try await session.assertWebsitePasskey(offerID: offer, item: item,
                credentialID: id, passwordProof: password, biometricVerified: biometricVerified)
            return .passkey(challenge, assertion)
        case (.registerPasskey(let request), .registerPasskey(let item)):
            let registration = try await session.registerWebsitePasskey(request, item: item,
                passwordProof: password, biometricVerified: biometricVerified)
            return .registration(request, registration)
        default:
            throw PilotError.unavailable
        }
    }
}

struct CredentialProviderChoice: Sendable {
    enum Selection: Sendable {
        case password(CredentialCandidate)
        case oneTimeCode(CredentialCandidate)
        case passkey(UUID, UUID, Data)
        case registerPasskey(UUID?)
    }

    let label: String
    let selection: Selection

    var requiresPassword: Bool {
        switch selection {
        case .password(let selected): selected.requiresPassword
        case .oneTimeCode(let selected): selected.requiresPassword
        case .passkey, .registerPasskey: true
        }
    }

    static func disambiguated(_ choices: [Self]) -> [Self] {
        let totals = Dictionary(grouping: choices, by: \.label).mapValues(\.count)
        var positions: [String: Int] = [:]
        return choices.map { choice in
            guard let total = totals[choice.label], total > 1 else { return choice }
            positions[choice.label, default: 0] += 1
            return Self(label: "\(choice.label) (\(positions[choice.label, default: 0]) of \(total))", selection: choice.selection)
        }
    }
}

enum CredentialProviderResponse: Sendable {
    case password(ProviderPassword)
    case oneTimeCode(String)
    case passkey(WebsitePasskeyRequest, WebsitePasskeyAssertion)
    case registration(WebsitePasskeyRegistrationRequest, WebsitePasskeyRegistration)

    @MainActor var registrationCredential: ASPasskeyRegistrationCredential? {
        guard case .registration(let request, let response) = self else { return nil }
        return ASPasskeyRegistrationCredential(relyingParty: request.relyingPartyID,
            clientDataHash: request.clientDataHash, credentialID: response.credentialID,
            attestationObject: response.attestationObject)
    }

    @MainActor func complete(in context: ASCredentialProviderExtensionContext) {
        switch self {
        case .password(let value):
            context.completeRequest(withSelectedCredential: ASPasswordCredential(user: value.username,
                password: value.password), completionHandler: nil)
        case .oneTimeCode(let code):
            guard #available(macOS 15.0, iOS 18.0, *) else { return }
            context.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
        case .passkey(let request, let assertion):
            context.completeAssertionRequest(using: ASPasskeyAssertionCredential(
                userHandle: assertion.userHandle ?? Data(), relyingParty: request.relyingPartyID,
                signature: assertion.signature, clientDataHash: request.clientDataHash,
                authenticatorData: assertion.authenticatorData, credentialID: assertion.credentialID), completionHandler: nil)
        case .registration:
            if let credential = registrationCredential {
                context.completeRegistrationRequest(using: credential, completionHandler: nil)
            }
        }
    }
}
