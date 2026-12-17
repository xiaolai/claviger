import CryptoKit
import Darwin
import Foundation

public enum ItemCreation: Equatable, Sendable {
    case unavailable, historyUnavailable, available, uncertain, saved(UUID)
}

public struct CreatedItemFormState: Sendable, Equatable {
    public let kind: ItemKind
    public let name: String
    public let notes: String
    public let username: String
    public let password: String
    public let totp: String
    public let uris: [EditableURI]
    public let cardFields: [String: String]
    public let identityFields: [String: String]
    public let sshPrivateKey: String
    public let sshPublicKey: String
    public let sshFingerprint: String
    public let customFields: [EditableCustomField]
    public let folderID: UUID?
    public let favorite: Bool
    public let reprompt: Bool

    public init(
        kind: ItemKind,
        name: String,
        notes: String = "",
        username: String = "",
        password: String = "",
        totp: String = "",
        uris: [EditableURI] = [],
        cardFields: [String: String] = [:],
        identityFields: [String: String] = [:],
        sshPrivateKey: String = "",
        sshPublicKey: String = "",
        sshFingerprint: String = "",
        customFields: [EditableCustomField] = [],
        folderID: UUID? = nil,
        favorite: Bool = false,
        reprompt: Bool = false
    ) {
        self.kind = kind
        self.name = name
        self.notes = notes
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
        self.cardFields = cardFields
        self.identityFields = identityFields
        self.sshPrivateKey = sshPrivateKey
        self.sshPublicKey = sshPublicKey
        self.sshFingerprint = sshFingerprint
        self.customFields = customFields
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
    }

    public static func == (lhs: CreatedItemFormState, rhs: CreatedItemFormState) -> Bool {
        let lhsURIs = lhs.uris.compactMap { entry -> (String, Int?)? in
            let t = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty ? nil : (t, entry.match)
        }
        let rhsURIs = rhs.uris.compactMap { entry -> (String, Int?)? in
            let t = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty ? nil : (t, entry.match)
        }
        guard lhs.kind == rhs.kind,
              lhs.name == rhs.name,
              lhs.notes == rhs.notes,
              lhs.username == rhs.username,
              lhs.password == rhs.password else { return false }
        let lhsTOTP = lhs.totp.trimmingCharacters(in: .whitespacesAndNewlines)
        let rhsTOTP = rhs.totp.trimmingCharacters(in: .whitespacesAndNewlines)
        guard lhsTOTP == rhsTOTP,
              lhsURIs.count == rhsURIs.count,
              zip(lhsURIs, rhsURIs).allSatisfy({ $0.0 == $1.0 && $0.1 == $1.1 }) else { return false }
        return lhs.cardFields == rhs.cardFields
            && lhs.identityFields == rhs.identityFields
            && lhs.sshPrivateKey == rhs.sshPrivateKey
            && lhs.sshPublicKey == rhs.sshPublicKey
            && lhs.sshFingerprint == rhs.sshFingerprint
            && EditableCustomField.contentMatches(lhs.customFields, rhs.customFields)
            && lhs.folderID == rhs.folderID
            && lhs.favorite == rhs.favorite
            && lhs.reprompt == rhs.reprompt
    }
}

public enum ItemCreationOutcome: Sendable, Equatable {
    case completed(UUID?)
    case partialFailure(
        createdID: UUID,
        remainingAttachments: [URL],
        journaledAttachmentURL: URL?,
        proofRequired: Bool,
        needsSecondaryEdits: Bool,
        needsSyncRefresh: Bool,
        baseline: CreatedItemFormState
    )
    case unconfirmedAttachmentsBlocked
    case failed
}

public enum CreatedItemEditPlanner {
    public static func buildCreationExtraEdits(
        details: NewItemDetails?,
        totp: String?,
        uris: [EditableURI],
        customFields: [EditableCustomField],
        folderID: UUID?,
        favorite: Bool,
        reprompt: Bool
    ) -> [ItemEdit] {
        var extraEdits = [ItemEdit]()
        if let totp = totp?.trimmingCharacters(in: .whitespacesAndNewlines), !totp.isEmpty {
            extraEdits.append(.totp(totp))
        }
        let primaryWebsite: String = {
            if case .login(let login) = details {
                return login.website
            }
            return ""
        }()
        if let urisToSave = MultiVaultWorkspace.normalizedLoginCreationURIs(uris, primaryWebsite: primaryWebsite).urisToSave {
            extraEdits.append(.uris(urisToSave))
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
        return extraEdits
    }

    public static func buildBaselineDeltaEdits(
        from baseline: CreatedItemFormState,
        to current: CreatedItemFormState,
        includePendingCreationExtras: Bool
    ) -> [ItemEdit] {
        guard baseline.kind == current.kind else { return [] }
        var changes = [ItemEdit]()
        if current.name != baseline.name {
            changes.append(.name(current.name))
        }
        switch current.kind {
        case .login:
            if current.username != baseline.username {
                changes.append(.username(current.username))
            }
            if current.password != baseline.password {
                changes.append(current.password.isEmpty ? .clearPassword : .password(current.password))
            }
            let trimmedCurrentTOTP = current.totp.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedBaseTOTP = baseline.totp.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedCurrentTOTP != trimmedBaseTOTP {
                changes.append(trimmedCurrentTOTP.isEmpty ? .clearTotp : .totp(trimmedCurrentTOTP))
            } else if includePendingCreationExtras, !trimmedCurrentTOTP.isEmpty {
                changes.append(.totp(trimmedCurrentTOTP))
            }
            let normalizedCurrentURIs = current.uris.compactMap { entry -> EditableURI? in
                let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : EditableURI(id: entry.id, uri: trimmed, match: entry.match)
            }
            let normalizedBaseURIs = baseline.uris.compactMap { entry -> EditableURI? in
                let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : EditableURI(id: entry.id, uri: trimmed, match: entry.match)
            }
            let urisDiffer = normalizedCurrentURIs.map(\.uri) != normalizedBaseURIs.map(\.uri)
                || normalizedCurrentURIs.map(\.match) != normalizedBaseURIs.map(\.match)
            if urisDiffer {
                changes.append(.uris(normalizedCurrentURIs))
            } else if includePendingCreationExtras {
                let primaryWebsite = MultiVaultWorkspace.normalizedLoginCreationURIs(current.uris, primaryWebsite: "").primaryWebsite
                if let urisToSave = MultiVaultWorkspace.normalizedLoginCreationURIs(current.uris, primaryWebsite: primaryWebsite).urisToSave {
                    changes.append(.uris(urisToSave))
                }
            }
        case .card:
            for spec in NewPersonalDetails.Kind.card.inputs {
                let newVal = current.cardFields[spec.id] ?? ""
                let oldVal = baseline.cardFields[spec.id] ?? ""
                if newVal != oldVal {
                    changes.append(.cardField(spec.id, newVal))
                }
            }
        case .identity:
            for spec in NewPersonalDetails.Kind.identity.inputs {
                let newVal = current.identityFields[spec.id] ?? ""
                let oldVal = baseline.identityFields[spec.id] ?? ""
                if newVal != oldVal {
                    changes.append(.identityField(spec.id, newVal))
                }
            }
        case .sshKey:
            if current.sshPrivateKey != baseline.sshPrivateKey {
                changes.append(.sshField("privateKey", current.sshPrivateKey))
            }
            if current.sshPublicKey != baseline.sshPublicKey {
                changes.append(.sshField("publicKey", current.sshPublicKey))
            }
            if current.sshFingerprint != baseline.sshFingerprint {
                changes.append(.sshField("keyFingerprint", current.sshFingerprint))
            }
        case .note:
            break
        }
        if current.notes != baseline.notes {
            changes.append(current.notes.isEmpty ? .clearNotes : .notes(current.notes))
        }
        if !EditableCustomField.contentMatches(current.customFields, baseline.customFields) {
            changes.append(.customFields(current.customFields))
        } else if includePendingCreationExtras && !current.customFields.isEmpty {
            changes.append(.customFields(current.customFields))
        }
        if current.reprompt != baseline.reprompt {
            changes.append(.reprompt(current.reprompt))
        } else if includePendingCreationExtras && current.reprompt {
            changes.append(.reprompt(true))
        }
        if current.folderID != baseline.folderID {
            changes.append(.folder(current.folderID))
        } else if includePendingCreationExtras, let folderID = current.folderID {
            changes.append(.folder(folderID))
        }
        if current.favorite != baseline.favorite {
            changes.append(.favorite(current.favorite))
        } else if includePendingCreationExtras && current.favorite {
            changes.append(.favorite(true))
        }
        return changes
    }
}

public struct NewLogin: Sendable {
    public let username: String
    public let password: String
    public let website: String
    let hasTOTP: Bool

    public init(username: String, password: String, website: String, hasTOTP: Bool = false) {
        self.username = username
        self.password = password
        self.website = website
        self.hasTOTP = hasTOTP
    }

    private static let allowedImportSchemes: Set<String> = [
        "https", "http", "ssh", "sftp", "ftp", "ftps",
        "androidapp", "iosapp", "app", "rdp", "vnc",
        "postgres", "postgresql", "mysql", "mongodb",
    ]

    public var isValid: Bool {
        guard username.utf8.count <= 2048, password.utf8.count <= 16_384,
              website.utf8.count <= 8192 else { return false }
        // Allow empty passwords for passkey-only / SSO / verification-code-only logins.
        guard !password.isEmpty || !username.isEmpty || !website.isEmpty || hasTOTP else { return false }
        if website.isEmpty { return true }
        guard !website.contains(where: { $0.isWhitespace || $0 == "\\" }),
              let url = URLComponents(string: website),
              let scheme = url.scheme?.lowercased(),
              Self.allowedImportSchemes.contains(scheme) else { return false }
        if scheme == "androidapp" || scheme == "iosapp" || scheme == "app" {
            return !(url.host ?? "").isEmpty || !url.path.isEmpty
        }
        return url.host?.isEmpty == false
    }
}

public struct NewPersonalDetails: Sendable {
    public struct Input: Identifiable, Sendable {
        public let id: String
        public let label: String
        public var secret = false
    }

    public enum Kind: String, Codable, Sendable {
        case card, identity

        var wireType: Int { self == .card ? 3 : 4 }
        public var inputs: [Input] {
            switch self {
            case .card:
                [.init(id: "cardholderName", label: "Cardholder name"), .init(id: "brand", label: "Brand"),
                 .init(id: "number", label: "Card number", secret: true), .init(id: "expMonth", label: "Expiration month"),
                 .init(id: "expYear", label: "Expiration year"), .init(id: "code", label: "Security code", secret: true)]
            case .identity:
                [.init(id: "title", label: "Title"), .init(id: "firstName", label: "First name"),
                 .init(id: "middleName", label: "Middle name"), .init(id: "lastName", label: "Last name"),
                 .init(id: "username", label: "Username"), .init(id: "company", label: "Company"),
                 .init(id: "email", label: "Email"), .init(id: "phone", label: "Phone"),
                 .init(id: "address1", label: "Address"), .init(id: "address2", label: "Address, line 2"),
                 .init(id: "address3", label: "Address, line 3"), .init(id: "city", label: "City"),
                 .init(id: "state", label: "State"), .init(id: "postalCode", label: "Postal code"),
                 .init(id: "country", label: "Country"), .init(id: "ssn", label: "Social security number", secret: true),
                 .init(id: "passportNumber", label: "Passport number", secret: true),
                 .init(id: "licenseNumber", label: "License number", secret: true)]
            }
        }

        var allowedKeys: Set<String> { Set(inputs.map(\.id)) }
    }

    public let kind: Kind
    public let fields: [String: String]

    public init(kind: Kind, fields: [String: String]) {
        self.kind = kind
        self.fields = fields.filter { !$0.value.isEmpty }
    }

    public var isValid: Bool {
        guard !fields.isEmpty, kind.allowedKeys.isSuperset(of: fields.keys),
              fields.values.allSatisfy({ $0.utf8.count <= 8192 }) else { return false }
        if kind == .identity { return true }
        if let number = fields["number"] {
            let cleaned = number.filter { $0 != " " && $0 != "-" }
            if !digits(cleaned, 8...23) { return false }
        }
        if let month = fields["expMonth"], !digits(month, 1...2) || !(1...12).contains(Int(month) ?? 0) { return false }
        if let year = fields["expYear"], !(digits(year, 2...2) || digits(year, 4...4)) { return false }
        if let code = fields["code"], !digits(code, 3...6) { return false }
        return true
    }

    private func digits(_ text: String, _ length: ClosedRange<Int>) -> Bool {
        length.contains(text.utf8.count) && text.utf8.allSatisfy { (48...57).contains($0) }
    }
}

public enum NewItemDetails: Sendable {
    case login(NewLogin)
    case personal(NewPersonalDetails)

    public var isValid: Bool {
        switch self {
        case .login(let value): value.isValid
        case .personal(let value): value.isValid
        }
    }
}

struct EncryptedItem: Codable, Sendable {
    struct Login: Codable, Sendable {
        let username: String
        let password: String
        let website: String?
        let checksum: String?
    }

    struct Personal: Codable, Sendable {
        let kind: NewPersonalDetails.Kind
        let fields: [String: String]

        var fingerprintFields: [String] {
            [kind.rawValue] + fields.sorted(by: { $0.key < $1.key }).flatMap { [$0.key, $0.value] }
        }
    }

    let name: String
    let notes: String
    let markerName: String
    let markerValue: String
    let login: Login?
    let personal: Personal?

    var fingerprint: String {
        var values = [name, notes, markerName, markerValue]
        if let login {
            values += [login.username, login.password, login.website ?? "", login.checksum ?? ""]
        }
        if let personal { values += personal.fingerprintFields }
        return Self.fingerprint(values)
    }

    func requestBody(account: UUID, keyID: String?) throws -> Data {
        var body: [String: Any] = [
            "type": personal?.kind.wireType ?? (login == nil ? 2 : 1), "name": name, "notes": notes, "favorite": false, "reprompt": 0,
            "encryptedFor": account.uuidString.lowercased(),
            "fields": [["type": 1, "name": markerName, "value": markerValue]],
        ]
        if let login {
            var uris: [[String: Any]] = []
            if let website = login.website, let checksum = login.checksum {
                uris.append(["uri": website, "uriChecksum": checksum, "match": 3])
            }
            body["login"] = ["username": login.username, "password": login.password, "uris": uris]
        } else if let personal {
            body[personal.kind.rawValue] = personal.fields
        } else {
            body["secureNote"] = ["type": 0]
        }
        body["encryptedByKeyId"] = keyID
        return try JSONSerialization.data(withJSONObject: body)
    }

    static func matchingRecords(_ payload: Data, fingerprint: String) throws -> [UUID] {
        guard let envelope = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
              let ciphers = value("ciphers", in: envelope) as? [[String: Any]] else { throw PilotError.invalidSnapshot }
        return ciphers.compactMap { cipher in
            guard let type = value("type", in: cipher) as? Int, (1...5).contains(type),
                  null(value("organizationId", in: cipher)),
                  let id = (value("id", in: cipher) as? String).flatMap(UUID.init(uuidString:)),
                  let name = value("name", in: cipher) as? String,
                  let notes = value("notes", in: cipher) as? String,
                  let fields = value("fields", in: cipher) as? [[String: Any]],
                  fields.count == 1, let marker = fields.first,
                  value("type", in: marker) as? Int == 1,
                  let label = value("name", in: marker) as? String,
                  let identifier = value("value", in: marker) as? String
            else { return nil }
            var values = [name, notes, label, identifier]
            if type == 1 {
                guard let login = value("login", in: cipher) as? [String: Any],
                      let username = value("username", in: login) as? String,
                      let password = value("password", in: login) as? String else { return nil }
                let uris = value("uris", in: login) as? [[String: Any]] ?? []
                if uris.isEmpty {
                    values += [username, password, "", ""]
                } else {
                    guard uris.count == 1, let uri = uris.first, value("match", in: uri) as? Int == 3,
                          let website = value("uri", in: uri) as? String,
                          let checksum = value("uriChecksum", in: uri) as? String else { return nil }
                    values += [username, password, website, checksum]
                }
            }
            if type == 3 || type == 4 {
                let kind: NewPersonalDetails.Kind = type == 3 ? .card : .identity
                guard let section = value(kind.rawValue, in: cipher) as? [String: Any] else { return nil }
                var encrypted: [String: String] = [:]
                for key in kind.allowedKeys {
                    let entry = value(key, in: section)
                    if null(entry) { continue }
                    guard let text = entry as? String else { return nil }
                    encrypted[key] = text
                }
                guard !encrypted.isEmpty else { return nil }
                values += Personal(kind: kind, fields: encrypted).fingerprintFields
            }
            return Self.fingerprint(values) == fingerprint ? id : nil
        }
    }

    private static func value(_ key: String, in object: [String: Any]) -> Any? {
        object[key] ?? object[key.prefix(1).uppercased() + key.dropFirst()]
    }

    private static func null(_ value: Any?) -> Bool { value == nil || value is NSNull }

    private static func fingerprint(_ ciphertexts: [String]) -> String {
        // EncString's ASCII alphabet excludes NUL.
        let input = Data(ciphertexts.joined(separator: "\u{0}").utf8)
        return SHA256.hash(data: input).map { String(format: "%02x", $0) }.joined()
    }
}

struct CreateJournal {
    struct Entry: Codable {
        let fingerprint: String
        let draftTag: String
        var saved: UUID?
    }

    private struct State: Codable {
        var active: Entry?
        var retired: [String] = []
        var keyIdentifier: String?
    }

    let directory: URL
    let account: Account

    private var path: URL {
        let input = Data("\(account.server)\n\(account.id.uuidString)".utf8)
        let scope = SHA256.hash(data: input).map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent("create-note-\(scope).json")
    }

    func entry() throws -> Entry? {
        try state().active
    }

    func retiredDrafts() throws -> [String] {
        try state().retired
    }

    func needsKeyValidation() throws -> Bool {
        let current = try state()
        return current.keyIdentifier != nil || !current.retired.isEmpty
    }

    static func draftTag(name: String, notes: String, details: NewItemDetails?, additionalFields: [String] = [], key: SymmetricKey) throws -> String {
        var fields = [name, notes]
        switch details {
        case .login(let login): fields += [login.username, login.password, login.website]
        case .personal(let personal):
            fields += ["personal-v2", personal.kind.rawValue]
            fields += personal.fields.sorted(by: { $0.key < $1.key }).flatMap { [$0.key, $0.value] }
        case nil: break
        }
        if !additionalFields.isEmpty {
            fields += ["extra-scope"] + additionalFields
        }
        var bytes = try JSONEncoder().encode(fields)
        defer { bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex) }
        return HMAC<SHA256>.authenticationCode(for: bytes, using: key)
            .map { String(format: "%02x", $0) }.joined()
    }

    private func state() throws -> State {
        let bytes: Data
        do {
            bytes = try Data(contentsOf: path)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return State()
        } catch {
            throw PilotError.storage
        }
        guard let value = try? JSONDecoder().decode(State.self, from: bytes) else {
            throw PilotError.createHistoryUnavailable
        }
        return value
    }

    func validateKey(_ key: SymmetricKey) throws {
        if let expected = try state().keyIdentifier,
           expected != Self.keyIdentifier(key) { throw PilotError.createHistoryUnavailable }
    }

    func write(_ entry: Entry, key: SymmetricKey? = nil) throws {
        var current = try state()
        current.active = entry
        if let key { current.keyIdentifier = Self.keyIdentifier(key) }
        try persist(current)
    }

    private static func keyIdentifier(_ key: SymmetricKey) -> String {
        HMAC<SHA256>.authenticationCode(for: Data("Claviger create journal key v1".utf8), using: key)
            .map { String(format: "%02x", $0) }.joined()
    }

    private func persist(_ state: State) throws {
        try DurableVaultFile.write(JSONEncoder().encode(state), to: path)
    }

    func clear() throws {
        var current = try state()
        current.active = nil
        if current.retired.isEmpty { current.keyIdentifier = nil }
        try persist(current)
    }

    func retire() throws {
        var current = try state()
        guard let active = current.active, active.saved == nil else {
            throw PilotError.unavailable
        }
        current.retired.append(active.draftTag)
        current.active = nil
        try persist(current)
    }

    func setAside() throws {
        let backup = directory.appendingPathComponent("create-history-\(UUID().uuidString).json")
        try FileManager.default.moveItem(at: path, to: backup)
        try DurableVaultFile.flushDirectory(directory)
    }
}

enum DurableVaultFile {
    static func write(_ bytes: Data, to path: URL) throws {
        let directory = path.deletingLastPathComponent()
        let staged = directory.appendingPathComponent("vault-stage-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: staged) }
        do {
            try bytes.write(to: staged, options: .withoutOverwriting)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: staged.path)
            let file = try FileHandle(forWritingTo: staged)
            defer { try? file.close() }
            guard fcntl(file.fileDescriptor, F_FULLFSYNC) == 0, rename(staged.path, path.path) == 0 else {
                throw PilotError.storage
            }
            try flushDirectory(directory)
            guard fcntl(file.fileDescriptor, F_FULLFSYNC) == 0 else { throw PilotError.storage }
        } catch {
            throw PilotError.storage
        }
    }

    static func flushDirectory(_ directory: URL) throws {
        let descriptor = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard descriptor >= 0 else { throw PilotError.storage }
        defer { close(descriptor) }
        guard fsync(descriptor) == 0 else { throw PilotError.storage }
    }
}

public enum MobileItemCreationOutcome: Sendable, Equatable {
    case completed
    case partialFailure(createdID: UUID, needsSyncRefresh: Bool)
    case unconfirmedWithPendingTOTP
    case failed
}

public protocol MobileVaultCreateClient: Sendable {
    func submitNewItem(
        name: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String]
    ) async throws -> VaultSession.NewItemSubmissionOutcome
    func sync() async throws -> VaultPresentation
    func presentation() async throws -> VaultPresentation
    func prepareItemEdit(item: UUID, passwordProof: String?) async throws -> ItemEditDraft
    func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String?) async throws -> VaultPresentation
    func cancelItemEdit(_ ticket: UUID) async
}

extension VaultSession: MobileVaultCreateClient {}

public enum MobileCreateExecutor {
    @MainActor
    public static func execute(
        client: any MobileVaultCreateClient,
        name: String,
        notes: String,
        details: NewItemDetails?,
        totp: String?,
        existingCreatedID: UUID?,
        needsSyncRefresh: Bool,
        existingItemIDs: Set<UUID>,
        isStillValid: @MainActor () -> Bool,
        onPresentation: @MainActor (VaultPresentation) -> Void,
        onLock: @MainActor () -> Void,
        onError: @MainActor (String) -> Void,
        unconfirmedMessage: String,
        saveFailedMessage: String
    ) async -> MobileItemCreationOutcome {
        let trimmedTOTP = totp?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let draftFields = trimmedTOTP.isEmpty ? [] : ["totp", trimmedTOTP]
        var activeCreatedID = existingCreatedID

        do {
            if activeCreatedID == nil {
                let submission = try await client.submitNewItem(
                    name: name,
                    notes: notes,
                    details: details,
                    additionalDraftFields: draftFields
                )
                let view = submission.presentation
                let createdOutcome = view.itemCreation
                guard isStillValid() else { return .failed }
                onPresentation(view)
                if let confirmedID = submission.confirmedDraftID, !existingItemIDs.contains(confirmedID) {
                    activeCreatedID = confirmedID
                } else if submission.reconciledOtherDraft {
                    if trimmedTOTP.isEmpty {
                        return .completed
                    }
                    onError(unconfirmedMessage)
                    return .unconfirmedWithPendingTOTP
                } else {
                    switch createdOutcome {
                    case .saved:
                        if submission.confirmedDraftID != nil {
                            return .completed
                        }
                        if trimmedTOTP.isEmpty {
                            return .completed
                        }
                        onError(unconfirmedMessage)
                        return .unconfirmedWithPendingTOTP
                    case .uncertain, .historyUnavailable:
                        if trimmedTOTP.isEmpty {
                            return .completed
                        }
                        onError(unconfirmedMessage)
                        return .unconfirmedWithPendingTOTP
                    case .available, .unavailable:
                        onError(saveFailedMessage)
                        return .failed
                    }
                }
            }

            guard let targetID = activeCreatedID else { return .failed }
            if needsSyncRefresh {
                do {
                    let synced = try await client.sync()
                    guard isStillValid() else { return .failed }
                    onPresentation(synced)
                    return .completed
                } catch {
                    guard isStillValid() else { return .failed }
                    if let remaining = try? await client.presentation() {
                        guard isStillValid() else { return .failed }
                        onPresentation(remaining)
                    } else {
                        guard isStillValid() else { return .failed }
                        onLock()
                        return .failed
                    }
                    onError(error.localizedDescription)
                    return .partialFailure(createdID: targetID, needsSyncRefresh: true)
                }
            }

            if !trimmedTOTP.isEmpty {
                var activeDraftID: UUID?
                do {
                    let draft = try await client.prepareItemEdit(item: targetID, passwordProof: nil)
                    activeDraftID = draft.id
                    guard isStillValid() else {
                        await client.cancelItemEdit(draft.id)
                        activeDraftID = nil
                        return .failed
                    }
                    let updated = try await client.saveItemEdits(draft.id, changes: [.totp(trimmedTOTP)], passwordProof: nil)
                    activeDraftID = nil
                    guard isStillValid() else { return .failed }
                    onPresentation(updated)
                } catch {
                    if let activeDraftID {
                        await client.cancelItemEdit(activeDraftID)
                    }
                    guard isStillValid() else { return .failed }
                    let savedNeedsSync = (error as? PilotError) == .editSavedNeedsSync
                    if savedNeedsSync, let synced = try? await client.sync() {
                        guard isStillValid() else { return .failed }
                        onPresentation(synced)
                        return .completed
                    }
                    guard isStillValid() else { return .failed }
                    if let remaining = try? await client.presentation() {
                        guard isStillValid() else { return .failed }
                        onPresentation(remaining)
                    } else {
                        guard isStillValid() else { return .failed }
                        onLock()
                        return .failed
                    }
                    onError(error.localizedDescription)
                    return .partialFailure(createdID: targetID, needsSyncRefresh: savedNeedsSync)
                }
            }
            return .completed
        } catch {
            let remaining = try? await client.presentation()
            guard isStillValid() else { return .failed }
            if let remaining {
                onPresentation(remaining)
                switch remaining.itemCreation {
                case .saved:
                    if trimmedTOTP.isEmpty { return .completed }
                    if let savedID = activeCreatedID {
                        onError(error.localizedDescription)
                        return .partialFailure(createdID: savedID, needsSyncRefresh: false)
                    }
                    onError(unconfirmedMessage)
                    return .unconfirmedWithPendingTOTP
                case .uncertain, .historyUnavailable:
                    if trimmedTOTP.isEmpty { return .completed }
                    onError(unconfirmedMessage)
                    return .unconfirmedWithPendingTOTP
                case .available, .unavailable:
                    break
                }
            } else {
                onLock()
            }
            onError(error.localizedDescription)
            return .failed
        }
    }
}
