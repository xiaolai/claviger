import Compression
import CryptoKit
import Foundation

// MARK: - Import Formats & Models

public enum VaultImportFormat: String, CaseIterable, Identifiable, Codable, Sendable {
    case onePassword1PUX = "1pux"
    case onePassword1PIF = "1pif"
    case bitwardenJSON = "bitwarden-json"
    case bitwardenCSV = "bitwarden-csv"
    case chromeCSV = "chrome-csv"
    case applePasswordsCSV = "apple-passwords-csv"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .onePassword1PUX: "1Password (.1pux)"
        case .onePassword1PIF: "1Password 7 (.1pif)"
        case .bitwardenJSON: "Bitwarden / Claviger JSON"
        case .bitwardenCSV: "Bitwarden CSV"
        case .chromeCSV: "Chrome / Edge / Brave CSV"
        case .applePasswordsCSV: "Apple Passwords CSV"
        }
    }

    public var shortLabel: String {
        switch self {
        case .onePassword1PUX: "1Password"
        case .onePassword1PIF: "1Password 7"
        case .bitwardenJSON: "Bitwarden JSON"
        case .bitwardenCSV: "Bitwarden CSV"
        case .chromeCSV: "Chrome CSV"
        case .applePasswordsCSV: "Apple Passwords"
        }
    }
}

public enum VaultImportDuplicateStrategy: String, CaseIterable, Identifiable, Sendable {
    case skip
    case keepBoth

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .skip: L10n("importer.strategy.skip")
        case .keepBoth: L10n("importer.strategy.keep_both")
        }
    }
}

public enum VaultImportError: LocalizedError, Equatable, Sendable {
    case emptyInput
    case fileTooLarge(limitMB: Int)
    case unsupportedFormat
    case encryptedExportUnsupported
    case malformedArchive(String)
    case malformedJSON(String)
    case malformedCSV(String)
    case noImportableItems

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            L10n("importer.error.empty")
        case .fileTooLarge(let limitMB):
            L10n("importer.error.too_large_fmt", limitMB)
        case .unsupportedFormat:
            L10n("importer.error.unsupported")
        case .encryptedExportUnsupported:
            L10n("importer.error.encrypted_unsupported")
        case .malformedArchive(let reason):
            L10n("importer.error.malformed_archive_fmt", reason)
        case .malformedJSON(let reason):
            L10n("importer.error.malformed_json_fmt", reason)
        case .malformedCSV(let reason):
            L10n("importer.error.malformed_csv_fmt", reason)
        case .noImportableItems:
            L10n("importer.error.no_items")
        }
    }
}

public struct ImportedCustomField: Hashable, Sendable {
    public let name: String
    public let value: String
    public let hidden: Bool

    public init(name: String, value: String, hidden: Bool = false) {
        self.name = name
        self.value = value
        self.hidden = hidden
    }
}

public struct ImportedCipher: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let name: String
    public let kind: ItemKind
    public let folderName: String?
    public let notes: String
    public let favorite: Bool
    public let reprompt: Bool
    public let username: String
    public let password: String
    public let uris: [String]
    public let totp: String?
    public let cardFields: [String: String]
    public let identityFields: [String: String]
    public let sshKeyFields: [String: String]
    public let customFields: [ImportedCustomField]
    public let tags: [String]

    public init(
        id: UUID = UUID(),
        name: String,
        kind: ItemKind,
        folderName: String? = nil,
        notes: String = "",
        favorite: Bool = false,
        reprompt: Bool = false,
        username: String = "",
        password: String = "",
        uris: [String] = [],
        totp: String? = nil,
        cardFields: [String: String] = [:],
        identityFields: [String: String] = [:],
        sshKeyFields: [String: String] = [:],
        customFields: [ImportedCustomField] = [],
        tags: [String] = []
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.folderName = folderName
        self.notes = notes
        self.favorite = favorite
        self.reprompt = reprompt
        self.username = username
        self.password = password
        self.uris = uris
        self.totp = totp
        self.cardFields = cardFields
        self.identityFields = identityFields
        self.sshKeyFields = sshKeyFields
        self.customFields = customFields
        self.tags = tags
    }

    public var primarySubtitle: String {
        if !username.isEmpty { return username }
        if let firstURI = uris.first, !firstURI.isEmpty { return firstURI }
        if let brand = cardFields["brand"], !brand.isEmpty { return brand }
        if let email = identityFields["email"], !email.isEmpty { return email }
        if let fp = sshKeyFields["keyFingerprint"], !fp.isEmpty { return fp }
        return kind.label
    }

    var duplicateSignature: String {
        let normalizedName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedUser = username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedHost = uris.first.flatMap(VaultImporter.normalizedHost(for:)) ?? ""
        return "\(kind.rawValue)|\(normalizedName)|\(normalizedUser)|\(normalizedHost)"
    }

    var titleAndKindSignature: String {
        let normalizedName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return "\(kind.rawValue)|\(normalizedName)"
    }
}

public struct VaultImportWarning: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let row: Int?
    public let itemName: String
    public let message: String

    public init(id: UUID = UUID(), row: Int? = nil, itemName: String, message: String) {
        self.id = id
        self.row = row
        self.itemName = itemName
        self.message = message
    }
}

public struct VaultImportPlan: Sendable {
    public let format: VaultImportFormat
    public let fileName: String
    public let folders: [String]
    public let items: [ImportedCipher]
    public let duplicateItemIDs: Set<UUID>
    public let warnings: [VaultImportWarning]

    public init(
        format: VaultImportFormat,
        fileName: String,
        folders: [String],
        items: [ImportedCipher],
        duplicateItemIDs: Set<UUID>,
        warnings: [VaultImportWarning]
    ) {
        self.format = format
        self.fileName = fileName
        self.folders = folders
        self.items = items
        self.duplicateItemIDs = duplicateItemIDs
        self.warnings = warnings
    }

    public var totalCount: Int { items.count }
    public var duplicateCount: Int { duplicateItemIDs.count }
    public var loginCount: Int { items.filter { $0.kind == .login }.count }
    public var noteCount: Int { items.filter { $0.kind == .note }.count }
    public var cardCount: Int { items.filter { $0.kind == .card }.count }
    public var identityCount: Int { items.filter { $0.kind == .identity }.count }
    public var sshKeyCount: Int { items.filter { $0.kind == .sshKey }.count }

    public func isDuplicate(_ item: ImportedCipher) -> Bool {
        duplicateItemIDs.contains(item.id)
    }

    public func itemsToImport(strategy: VaultImportDuplicateStrategy) -> [ImportedCipher] {
        switch strategy {
        case .skip:
            items.filter { !duplicateItemIDs.contains($0.id) }
        case .keepBoth:
            items
        }
    }

    public func skippedCount(strategy: VaultImportDuplicateStrategy) -> Int {
        switch strategy {
        case .skip: duplicateItemIDs.count
        case .keepBoth: 0
        }
    }
}

public struct VaultImportResult: Equatable, Sendable {
    public let importedCount: Int
    public let createdFolderCount: Int
    public let skippedDuplicateCount: Int
    public let warningCount: Int

    public init(importedCount: Int, createdFolderCount: Int, skippedDuplicateCount: Int, warningCount: Int) {
        self.importedCount = importedCount
        self.createdFolderCount = createdFolderCount
        self.skippedDuplicateCount = skippedDuplicateCount
        self.warningCount = warningCount
    }
}

// MARK: - Pure-Swift Zero-Dependency Importer

public enum VaultImporter {
    public static let maxArchiveBytes = 64 * 1024 * 1024
    public static let maxDecompressedBytes = 64 * 1024 * 1024
    public static let maxZipEntries = 4096

    public static func detectFormat(data: Data, fileName: String = "") -> VaultImportFormat? {
        guard !data.isEmpty else { return nil }
        let ext = URL(fileURLWithPath: fileName).pathExtension.lowercased()
        if ext == "1pux" || isZipMagic(data) {
            return .onePassword1PUX
        }

        let trimmed = stripUTF8BOM(data)
        if ext == "1pif" || looksLike1PIF(trimmed) {
            return .onePassword1PIF
        }
        if let firstNonWS = trimmed.first(where: { $0 != 0x20 && $0 != 0x09 && $0 != 0x0A && $0 != 0x0D }),
           firstNonWS == UInt8(ascii: "{") || ext == "json" {
            return .bitwardenJSON
        }

        if let text = String(data: trimmed, encoding: .utf8) {
            let header = firstCSVRow(in: text).map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            let headerSet = Set(header)
            if headerSet.contains("login_username") || headerSet.contains("login_password") || headerSet.contains("login_uri") {
                return .bitwardenCSV
            }
            if headerSet.contains("otpauth") || (headerSet.contains("title") && headerSet.contains("url") && headerSet.contains("username") && headerSet.contains("password")) {
                return .applePasswordsCSV
            }
            if headerSet.contains("name") && headerSet.contains("url") && headerSet.contains("username") && headerSet.contains("password") {
                return .chromeCSV
            }
        }
        return nil
    }

    public static func parse(
        data: Data,
        fileName: String,
        format: VaultImportFormat? = nil,
        existingItems: [ItemSummary] = []
    ) throws -> VaultImportPlan {
        guard !data.isEmpty else { throw VaultImportError.emptyInput }
        guard data.count <= maxArchiveBytes else {
            throw VaultImportError.fileTooLarge(limitMB: maxArchiveBytes / (1024 * 1024))
        }

        let resolvedFormat: VaultImportFormat
        if let explicit = format {
            resolvedFormat = explicit
        } else if let detected = detectFormat(data: data, fileName: fileName) {
            resolvedFormat = detected
        } else {
            throw VaultImportError.unsupportedFormat
        }

        let parsed: (folders: [String], items: [ImportedCipher], warnings: [VaultImportWarning])
        switch resolvedFormat {
        case .onePassword1PUX:
            parsed = try parse1PUX(data: data)
        case .onePassword1PIF:
            parsed = try parse1PIF(data: data)
        case .bitwardenJSON:
            parsed = try parseBitwardenJSON(data: data)
        case .bitwardenCSV:
            parsed = try parseBitwardenCSV(data: data)
        case .chromeCSV:
            parsed = try parseChromeCSV(data: data)
        case .applePasswordsCSV:
            parsed = try parseApplePasswordsCSV(data: data)
        }

        let duplicates = detectDuplicates(incoming: parsed.items, existing: existingItems)
        var folderSet = [String]()
        var seenFolders = Set<String>()
        for folder in parsed.folders {
            let clean = folder.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !clean.isEmpty else { continue }
            let key = clean.lowercased()
            if seenFolders.insert(key).inserted {
                folderSet.append(clean)
            }
        }
        for item in parsed.items {
            if let folder = item.folderName?.trimmingCharacters(in: .whitespacesAndNewlines), !folder.isEmpty {
                let key = folder.lowercased()
                if seenFolders.insert(key).inserted {
                    folderSet.append(folder)
                }
            }
        }

        return VaultImportPlan(
            format: resolvedFormat,
            fileName: fileName,
            folders: folderSet,
            items: parsed.items,
            duplicateItemIDs: duplicates,
            warnings: parsed.warnings
        )
    }

    public static func parse(
        fileURL: URL,
        format: VaultImportFormat? = nil,
        existingItems: [ItemSummary] = []
    ) throws -> VaultImportPlan {
        var resolvedURL = fileURL
        let resourceValues = try? fileURL.resourceValues(forKeys: [.isDirectoryKey, .fileSizeKey])
        if resourceValues?.isDirectory == true {
            let bundleDataURL = fileURL.appendingPathComponent("data.1pif", isDirectory: false)
            if FileManager.default.fileExists(atPath: bundleDataURL.path) {
                resolvedURL = bundleDataURL
            } else {
                throw VaultImportError.unsupportedFormat
            }
        }
        let values = try? resolvedURL.resourceValues(forKeys: [.fileSizeKey])
        if let size = values?.fileSize, size > maxArchiveBytes {
            throw VaultImportError.fileTooLarge(limitMB: maxArchiveBytes / (1024 * 1024))
        }
        let data = try Data(contentsOf: resolvedURL, options: [.mappedIfSafe])
        return try parse(data: data, fileName: resolvedURL.lastPathComponent, format: format, existingItems: existingItems)
    }

    // MARK: - Duplicate Detection

    private static func detectDuplicates(incoming: [ImportedCipher], existing: [ItemSummary]) -> Set<UUID> {
        var existingExact = Set<String>()
        var existingByTitleKind = Set<String>()
        for item in existing {
            let name = item.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let user = (item.subtitle ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let host = item.host.flatMap(normalizedHost(for:)) ?? ""
            existingExact.insert("\(item.kind.rawValue)|\(name)|\(user)|\(host)")
            if user.isEmpty && host.isEmpty {
                existingByTitleKind.insert("\(item.kind.rawValue)|\(name)")
            } else {
                existingExact.insert("\(item.kind.rawValue)|\(name)|\(user)|")
                existingByTitleKind.insert("\(item.kind.rawValue)|\(name)")
            }
        }

        var seenIncoming = Set<String>()
        var duplicates = Set<UUID>()
        for item in incoming {
            let exact = item.duplicateSignature
            let nameUserOnly = "\(item.kind.rawValue)|\(item.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())|\(item.username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())|"
            let isDup: Bool
            if existingExact.contains(exact) || (!item.username.isEmpty && existingExact.contains(nameUserOnly)) {
                isDup = true
            } else if item.username.isEmpty && item.uris.isEmpty && existingByTitleKind.contains(item.titleAndKindSignature) {
                isDup = true
            } else if !seenIncoming.insert(exact).inserted {
                isDup = true
            } else {
                isDup = false
            }
            if isDup {
                duplicates.insert(item.id)
            }
        }
        return duplicates
    }

    static func normalizedHost(for raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let comps = URLComponents(string: trimmed), let host = comps.host, !host.isEmpty {
            return host.lowercased()
        }
        if let comps = URLComponents(string: "https://\(trimmed)"), let host = comps.host, !host.isEmpty {
            return host.lowercased()
        }
        return nil
    }

    // MARK: - 1Password .1pux Parser (Pure-Swift ZIP + export.data)

    private static func parse1PUX(data: Data) throws -> ([String], [ImportedCipher], [VaultImportWarning]) {
        let exportJSONData = try extract1PUXExportData(from: data)
        guard let root = try? JSONSerialization.jsonObject(with: exportJSONData) as? [String: Any],
              let accounts = root["accounts"] as? [[String: Any]] else {
            throw VaultImportError.malformedArchive("export.data does not contain a valid 1Password accounts array.")
        }

        var folders = [String]()
        var items = [ImportedCipher]()
        var warnings = [VaultImportWarning]()

        for account in accounts {
            let vaults = account["vaults"] as? [[String: Any]] ?? []
            for vault in vaults {
                let vaultAttrs = vault["attrs"] as? [String: Any]
                let rawVaultName = (vaultAttrs?["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                let folderName = (rawVaultName?.isEmpty == false) ? rawVaultName : nil
                if let folderName { folders.append(folderName) }

                let rawItems = vault["items"] as? [[String: Any]] ?? []
                for (idx, rawItem) in rawItems.enumerated() {
                    let overview = rawItem["overview"] as? [String: Any] ?? [:]
                    let title = ((overview["title"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let resolvedTitle = title.isEmpty ? "Untitled 1Password Item" : title
                    let state = ((rawItem["state"] as? String) ?? "active").lowercased()
                    if state == "trashed" || state == "deleted" {
                        warnings.append(VaultImportWarning(row: idx + 1, itemName: resolvedTitle, message: "Skipped trashed 1Password item."))
                        continue
                    }

                    let category = (rawItem["categoryUuid"] as? String) ?? "001"
                    let favorite = (rawItem["favIndex"] as? Int ?? 0) > 0
                    let details = rawItem["details"] as? [String: Any] ?? [:]
                    let notes = (details["notesPlain"] as? String) ?? ""
                    let tags = (overview["tags"] as? [String] ?? [])
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }

                    var uris = [String]()
                    if let primaryURL = (overview["url"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !primaryURL.isEmpty {
                        uris.append(primaryURL)
                    }
                    for entry in overview["urls"] as? [[String: Any]] ?? [] {
                        if let u = (entry["url"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                           !u.isEmpty, !uris.contains(u) {
                            uris.append(u)
                        }
                    }

                    var username = ""
                    var password = ""
                    var totp: String?
                    var cardFields = [String: String]()
                    var identityFields = [String: String]()
                    var sshKeyFields = [String: String]()
                    var customFields = [ImportedCustomField]()

                    if let loginPassword = details["password"] as? String, !loginPassword.isEmpty {
                        password = loginPassword
                    }
                    for field in details["loginFields"] as? [[String: Any]] ?? [] {
                        let designation = ((field["designation"] as? String) ?? "").lowercased()
                        let fieldType = ((field["fieldType"] as? String) ?? "").uppercased()
                        let fieldName = ((field["name"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        let value = (field["value"] as? String) ?? ""
                        guard !value.isEmpty else { continue }
                        if designation == "username" || (username.isEmpty && (fieldName.lowercased().contains("user") || fieldName.lowercased().contains("email"))) {
                            username = value
                        } else if designation == "password" || fieldType == "P" {
                            if password.isEmpty {
                                password = value
                            } else {
                                customFields.append(ImportedCustomField(name: fieldName.isEmpty ? "Password" : fieldName, value: value, hidden: true))
                            }
                        } else if !fieldName.isEmpty {
                            customFields.append(ImportedCustomField(name: fieldName, value: value, hidden: fieldType == "P"))
                        }
                    }

                    let sections = details["sections"] as? [[String: Any]] ?? []
                    for section in sections {
                        let fields = section["fields"] as? [[String: Any]] ?? []
                        for field in fields {
                            let fieldTitle = ((field["title"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                            let fieldID = ((field["id"] as? String) ?? "").lowercased()
                            let valueObj = field["value"] as? [String: Any] ?? [:]

                            if let totpVal = (valueObj["totp"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !totpVal.isEmpty {
                                if totp == nil { totp = totpVal }
                                else { customFields.append(ImportedCustomField(name: fieldTitle.isEmpty ? "TOTP" : fieldTitle, value: totpVal, hidden: true)) }
                                continue
                            }

                            if let sshObj = valueObj["sshKey"] as? [String: Any] {
                                if let pk = sshObj["privateKey"] as? String, !pk.isEmpty { sshKeyFields["privateKey"] = pk }
                                if let pub = sshObj["publicKey"] as? String, !pub.isEmpty { sshKeyFields["publicKey"] = pub }
                                if let fp = sshObj["fingerprint"] as? String, !fp.isEmpty { sshKeyFields["keyFingerprint"] = fp }
                                continue
                            }

                            if let addr = valueObj["address"] as? [String: Any] {
                                if let s = addr["street"] as? String, !s.isEmpty { identityFields["address1"] = s }
                                if let c = addr["city"] as? String, !c.isEmpty { identityFields["city"] = c }
                                if let st = addr["state"] as? String, !st.isEmpty { identityFields["state"] = st }
                                if let z = addr["zip"] as? String, !z.isEmpty { identityFields["postalCode"] = z }
                                if let co = addr["country"] as? String, !co.isEmpty { identityFields["country"] = co }
                                continue
                            }

                            let extracted = extract1PUXFieldValue(valueObj)
                            guard let textVal = extracted.value, !textVal.isEmpty else { continue }

                            if category == "002" {
                                map1PUXCardField(id: fieldID, title: fieldTitle, value: textVal, into: &cardFields, extra: &customFields)
                            } else if category == "004" {
                                map1PUXIdentityField(id: fieldID, title: fieldTitle, value: textVal, into: &identityFields, extra: &customFields)
                            } else if category == "114" {
                                map1PUXSSHField(id: fieldID, title: fieldTitle, value: textVal, into: &sshKeyFields, extra: &customFields)
                            } else {
                                if fieldID == "username" && username.isEmpty {
                                    username = textVal
                                } else if fieldID == "password" && password.isEmpty {
                                    password = textVal
                                } else {
                                    customFields.append(ImportedCustomField(
                                        name: fieldTitle.isEmpty ? (fieldID.isEmpty ? "Field" : fieldID) : fieldTitle,
                                        value: textVal,
                                        hidden: extracted.hidden
                                    ))
                                }
                            }
                        }
                    }

                    let kind: ItemKind
                    switch category {
                    case "001", "005":
                        kind = .login
                    case "002":
                        kind = cardFields.isEmpty ? .note : .card
                    case "003":
                        kind = .note
                    case "004":
                        kind = identityFields.isEmpty ? .note : .identity
                    case "114":
                        kind = sshKeyFields.isEmpty ? .note : .sshKey
                    default:
                        kind = (!username.isEmpty || !password.isEmpty || !uris.isEmpty) ? .login : .note
                    }

                    items.append(ImportedCipher(
                        name: resolvedTitle,
                        kind: kind,
                        folderName: folderName,
                        notes: notes,
                        favorite: favorite,
                        reprompt: false,
                        username: username,
                        password: password,
                        uris: uris,
                        totp: totp,
                        cardFields: cardFields,
                        identityFields: identityFields,
                        sshKeyFields: sshKeyFields,
                        customFields: customFields,
                        tags: tags
                    ))
                }
            }
        }

        if items.isEmpty { throw VaultImportError.noImportableItems }
        return (folders, items, warnings)
    }

    private static func extract1PUXFieldValue(_ valueObj: [String: Any]) -> (value: String?, hidden: Bool) {
        if let concealed = valueObj["concealed"] as? String { return (concealed, true) }
        if let str = valueObj["string"] as? String { return (str, false) }
        if let email = valueObj["email"] as? [String: Any], let addr = email["email_address"] as? String { return (addr, false) }
        if let emailStr = valueObj["email"] as? String { return (emailStr, false) }
        if let url = valueObj["url"] as? String { return (url, false) }
        if let phone = valueObj["phone"] as? String { return (phone, false) }
        if let creditCard = valueObj["creditCardNumber"] as? String { return (creditCard, true) }
        if let creditCardType = valueObj["creditCardType"] as? String { return (creditCardType, false) }
        if let monthYear = valueObj["monthYear"] as? Int { return (String(monthYear), false) }
        if let dateEpoch = valueObj["date"] as? Double {
            let formatted = Date(timeIntervalSince1970: dateEpoch).ISO8601Format(.iso8601Date(timeZone: .gmt))
            return (formatted, false)
        }
        if let ref = valueObj["reference"] as? String { return (ref, false) }
        if let menu = valueObj["menu"] as? String { return (menu, false) }
        return (nil, false)
    }

    private static func map1PUXCardField(
        id: String,
        title: String,
        value: String,
        into card: inout [String: String],
        extra: inout [ImportedCustomField]
    ) {
        let key = id.lowercased()
        let lowTitle = title.lowercased()
        if key == "cvv" || key == "code" || lowTitle.contains("verification") || lowTitle.contains("cvv") || lowTitle.contains("security code") {
            card["code"] = value
        } else if key == "ccnum" || key == "number" || lowTitle == "number" || lowTitle.contains("card number") {
            card["number"] = value
        } else if key == "cardholder" || lowTitle.contains("cardholder") {
            card["cardholderName"] = value
        } else if key == "type" || key == "brand" || lowTitle == "type" {
            card["brand"] = value
        } else if key == "expiry" || lowTitle.contains("expiry") || lowTitle.contains("expiration") {
            let digits = value.filter(\.isNumber)
            if digits.count == 6 {
                card["expYear"] = String(digits.prefix(4))
                card["expMonth"] = String(Int(String(digits.suffix(2))) ?? 1)
            } else {
                let parts = value.split(whereSeparator: { $0 == "/" || $0 == "-" })
                if parts.count == 2 {
                    card["expMonth"] = String(parts[0]).trimmingCharacters(in: .whitespaces)
                    card["expYear"] = String(parts[1]).trimmingCharacters(in: .whitespaces)
                } else {
                    extra.append(ImportedCustomField(name: title.isEmpty ? "Expiry" : title, value: value, hidden: false))
                }
            }
        } else {
            extra.append(ImportedCustomField(name: title.isEmpty ? id : title, value: value, hidden: key.contains("pin")))
        }
    }

    private static func map1PUXIdentityField(
        id: String,
        title: String,
        value: String,
        into identity: inout [String: String],
        extra: inout [ImportedCustomField]
    ) {
        switch id.lowercased() {
        case "firstname": identity["firstName"] = value
        case "initial", "middlename": identity["middleName"] = value
        case "lastname": identity["lastName"] = value
        case "company": identity["company"] = value
        case "email": identity["email"] = value
        case "defphone", "cellphone", "homephone", "busphone", "phone":
            if identity["phone"] == nil { identity["phone"] = value }
            else { extra.append(ImportedCustomField(name: title.isEmpty ? id : title, value: value)) }
        case "username": identity["username"] = value
        case "number", "ssn": identity["ssn"] = value
        case "passport", "passportnumber": identity["passportNumber"] = value
        case "license", "licensenumber": identity["licenseNumber"] = value
        default:
            extra.append(ImportedCustomField(name: title.isEmpty ? id : title, value: value))
        }
    }

    private static func map1PUXSSHField(
        id: String,
        title: String,
        value: String,
        into ssh: inout [String: String],
        extra: inout [ImportedCustomField]
    ) {
        let low = (id + " " + title).lowercased()
        if low.contains("private") {
            ssh["privateKey"] = value
        } else if low.contains("public") {
            ssh["publicKey"] = value
        } else if low.contains("fingerprint") {
            ssh["keyFingerprint"] = value
        } else {
            extra.append(ImportedCustomField(name: title.isEmpty ? id : title, value: value, hidden: low.contains("passphrase")))
        }
    }

    // MARK: - Pure-Swift Bounded ZIP Reader (Stored + Raw Deflate via Compression)

    private static func isZipMagic(_ data: Data) -> Bool {
        data.count >= 4 && data[0] == 0x50 && data[1] == 0x4B && (data[2] == 0x03 || data[2] == 0x05)
    }

    private static func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    static func extract1PUXExportData(from zipData: Data) throws -> Data {
        guard zipData.count >= 22, isZipMagic(zipData) else {
            throw VaultImportError.malformedArchive("Missing ZIP header.")
        }

        // Locate End of Central Directory record (0x06054b50)
        let minOffset = max(0, zipData.count - 65_557)
        var eocdOffset: Int?
        var cursor = zipData.count - 22
        while cursor >= minOffset {
            if zipData[cursor] == 0x50,
               zipData[cursor + 1] == 0x4B,
               zipData[cursor + 2] == 0x05,
               zipData[cursor + 3] == 0x06 {
                let commentLen = Int(readUInt16LE(zipData, at: cursor + 20))
                if cursor + 22 + commentLen == zipData.count {
                    eocdOffset = cursor
                    break
                }
            }
            cursor -= 1
        }
        guard let eocd = eocdOffset else {
            throw VaultImportError.malformedArchive("Missing ZIP central directory footer.")
        }

        let totalEntries = Int(readUInt16LE(zipData, at: eocd + 10))
        let cdSize = Int(readUInt32LE(zipData, at: eocd + 12))
        let cdOffset = Int(readUInt32LE(zipData, at: eocd + 16))
        guard totalEntries <= maxZipEntries,
              cdOffset >= 0, cdSize >= 0,
              cdOffset + cdSize <= eocd else {
            throw VaultImportError.malformedArchive("Central directory bounds are invalid.")
        }

        var pos = cdOffset
        for _ in 0..<totalEntries {
            guard pos + 46 <= cdOffset + cdSize,
                  readUInt32LE(zipData, at: pos) == 0x0201_4B50 else {
                throw VaultImportError.malformedArchive("Corrupt central directory entry.")
            }
            let method = readUInt16LE(zipData, at: pos + 10)
            let compressedSize = Int(readUInt32LE(zipData, at: pos + 20))
            let uncompressedSize = Int(readUInt32LE(zipData, at: pos + 24))
            let nameLen = Int(readUInt16LE(zipData, at: pos + 28))
            let extraLen = Int(readUInt16LE(zipData, at: pos + 30))
            let commentLen = Int(readUInt16LE(zipData, at: pos + 32))
            let localOffset = Int(readUInt32LE(zipData, at: pos + 42))

            let nameStart = pos + 46
            guard nameStart + nameLen <= cdOffset + cdSize else {
                throw VaultImportError.malformedArchive("Entry name exceeds central directory bounds.")
            }
            let entryName = String(data: zipData.subdata(in: nameStart..<(nameStart + nameLen)), encoding: .utf8) ?? ""
            pos = nameStart + nameLen + extraLen + commentLen

            // Reject path traversal
            if entryName.hasPrefix("/") || entryName.contains("..") {
                throw VaultImportError.malformedArchive("Archive contains unsafe entry path.")
            }

            if entryName == "export.data" || entryName.hasSuffix("/export.data") {
                guard compressedSize >= 0, uncompressedSize >= 0,
                      compressedSize <= maxArchiveBytes,
                      uncompressedSize <= maxDecompressedBytes else {
                    throw VaultImportError.fileTooLarge(limitMB: maxDecompressedBytes / (1024 * 1024))
                }
                guard localOffset >= 0, localOffset + 30 <= zipData.count,
                      readUInt32LE(zipData, at: localOffset) == 0x0403_4B50 else {
                    throw VaultImportError.malformedArchive("Invalid local file header for export.data.")
                }
                let localNameLen = Int(readUInt16LE(zipData, at: localOffset + 26))
                let localExtraLen = Int(readUInt16LE(zipData, at: localOffset + 28))
                let dataStart = localOffset + 30 + localNameLen + localExtraLen
                let dataEnd = dataStart + compressedSize
                guard dataStart >= 0, dataEnd <= zipData.count else {
                    throw VaultImportError.malformedArchive("Compressed payload exceeds archive bounds.")
                }
                let payload = zipData.subdata(in: dataStart..<dataEnd)

                switch method {
                case 0:
                    return payload
                case 8:
                    return try inflateRawDeflate(payload, expectedSize: uncompressedSize)
                default:
                    throw VaultImportError.malformedArchive("Unsupported ZIP compression method \(method).")
                }
            }
        }

        throw VaultImportError.malformedArchive("Archive does not contain export.data.")
    }

    private static func inflateRawDeflate(_ compressed: Data, expectedSize: Int) throws -> Data {
        if expectedSize == 0 && compressed.isEmpty { return Data() }
        let cap = max(min(max(expectedSize, 4096), maxDecompressedBytes), 4096)
        var output = Data(count: cap)
        let decodedCount = output.withUnsafeMutableBytes { dstRaw -> Int in
            compressed.withUnsafeBytes { srcRaw -> Int in
                guard let dst = dstRaw.bindMemory(to: UInt8.self).baseAddress,
                      let src = srcRaw.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_decode_buffer(
                    dst, cap,
                    src, compressed.count,
                    nil,
                    COMPRESSION_ZLIB
                )
            }
        }
        guard decodedCount > 0, decodedCount <= maxDecompressedBytes else {
            throw VaultImportError.malformedArchive("Failed to decompress export.data.")
        }
        output.count = decodedCount
        return output
    }

    // MARK: - 1Password 7 .1pif Parser

    private static func is1PIFDelimiter(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.count >= 6 && trimmed.hasPrefix("***") && trimmed.hasSuffix("***")
    }

    private static func looksLike1PIF(_ trimmedData: Data) -> Bool {
        guard let text = String(data: trimmedData, encoding: .utf8) else { return false }
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { continue }
            if is1PIFDelimiter(line) { return true }
            if line.hasPrefix("{"),
               let lineData = line.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
               obj["typeName"] is String,
               obj["secureContents"] != nil || obj["uuid"] is String {
                return true
            }
            return false
        }
        return false
    }

    private static func parse1PIF(data: Data) throws -> ([String], [ImportedCipher], [VaultImportWarning]) {
        let clean = stripUTF8BOM(data)
        guard let text = String(data: clean, encoding: .utf8) else {
            throw VaultImportError.malformedJSON("1Password .1pif file is not valid UTF-8.")
        }

        var rawRecords: [(lineNo: Int, obj: [String: Any])] = []
        var warnings = [VaultImportWarning]()

        let lines = text.components(separatedBy: .newlines)
        for (idx, rawLine) in lines.enumerated() {
            let lineNo = idx + 1
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || is1PIFDelimiter(line) {
                continue
            }
            guard let lineData = line.data(using: .utf8),
                  let parsed = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any] else {
                warnings.append(VaultImportWarning(
                    row: lineNo,
                    itemName: "Line \(lineNo)",
                    message: "Skipped malformed .1pif JSON record."
                ))
                continue
            }
            rawRecords.append((lineNo, parsed))
        }

        if rawRecords.isEmpty {
            throw VaultImportError.malformedJSON("No valid .1pif records found.")
        }

        // Pass 1: Collect folders (`system.folder.Regular`) so `folderUuid` resolves regardless of order.
        var folders = [String]()
        var folderUUIDToName = [String: String]()
        for (_, obj) in rawRecords {
            guard (obj["typeName"] as? String) == "system.folder.Regular" else { continue }
            if obj["trashed"] as? Bool == true { continue }
            guard let title = (obj["title"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !title.isEmpty else { continue }
            folders.append(title)
            if let uuid = (obj["uuid"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !uuid.isEmpty {
                folderUUIDToName[uuid] = title
            }
        }

        // Pass 2: Convert records into ImportedCipher items.
        var items = [ImportedCipher]()
        for (lineNo, obj) in rawRecords {
            let typeName = (obj["typeName"] as? String) ?? ""
            if typeName == "system.folder.Regular" { continue }

            let rawTitle = ((obj["title"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let title = rawTitle.isEmpty ? "Untitled 1Password Item" : rawTitle

            if obj["trashed"] as? Bool == true {
                warnings.append(VaultImportWarning(row: lineNo, itemName: title, message: "Skipped trashed 1Password item."))
                continue
            }

            if typeName == "system.Tombstone" {
                warnings.append(VaultImportWarning(row: lineNo, itemName: title, message: "Skipped deleted 1Password tombstone."))
                continue
            }

            if typeName.hasPrefix("system.") {
                warnings.append(VaultImportWarning(row: lineNo, itemName: title, message: "Skipped unsupported 1Password system type '\(typeName)'."))
                continue
            }

            let openContents = obj["openContents"] as? [String: Any] ?? [:]
            let secureContents = obj["secureContents"] as? [String: Any] ?? [:]

            let hasAttachments = ((obj["attachments"] as? [Any])?.isEmpty == false)
                || ((secureContents["attachments"] as? [Any])?.isEmpty == false)
                || (secureContents["documentAttributes"] != nil)
            let isDocument = typeName.lowercased() == "document"
                || typeName.lowercased() == "wallet.document"
                || typeName.hasSuffix(".Document")

            if hasAttachments || isDocument {
                warnings.append(VaultImportWarning(
                    row: lineNo,
                    itemName: title,
                    message: "Binary document/attachment metadata is not included in .1pif exports."
                ))
            }

            let folderName: String? = (obj["folderUuid"] as? String)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .flatMap { folderUUIDToName[$0] }

            let favorite = ((obj["faveIndex"] as? Int) ?? (openContents["faveIndex"] as? Int) ?? 0) > 0
            var tags = (openContents["tags"] as? [String] ?? [])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            let notes = (secureContents["notesPlain"] as? String) ?? ""

            var uris = [String]()
            if let loc = (obj["location"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !loc.isEmpty {
                uris.append(loc)
            }
            for entry in secureContents["URLs"] as? [[String: Any]] ?? [] {
                if let u = (entry["url"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !u.isEmpty, !uris.contains(u) {
                    uris.append(u)
                }
            }

            struct SectionField1PIF {
                let section: String?
                let name: String
                let title: String
                let value: String
                let isTOTP: Bool
                let isConcealed: Bool
            }

            var sectionFields = [SectionField1PIF]()
            for sec in secureContents["sections"] as? [[String: Any]] ?? [] {
                let secTitle = (sec["title"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                let cleanSec = (secTitle?.isEmpty == false) ? secTitle : nil
                for field in sec["fields"] as? [[String: Any]] ?? [] {
                    let fname = ((field["n"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let rawFTitle = ((field["t"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let ftitle = rawFTitle.isEmpty ? fname : rawFTitle
                    let fkind = ((field["k"] as? String) ?? "string").lowercased()
                    guard let val = extract1PIFStringValue(field["v"]), !val.isEmpty else { continue }
                    let lowName = fname.lowercased()
                    let isTOTP = lowName.hasPrefix("totp_")
                        || lowName == "totp"
                        || val.lowercased().hasPrefix("otpauth://")
                    let isConcealed = fkind == "concealed"
                        || fkind == "creditcardnumber"
                        || lowName == "cvv"
                        || lowName == "pin"
                        || lowName == "password"
                    sectionFields.append(SectionField1PIF(
                        section: cleanSec,
                        name: fname,
                        title: ftitle,
                        value: val,
                        isTOTP: isTOTP,
                        isConcealed: isConcealed
                    ))
                }
            }

            var customFields = [ImportedCustomField]()
            func appendSectionCustom(_ sf: SectionField1PIF) {
                let label: String
                if let sec = sf.section, !sec.isEmpty, !sf.title.isEmpty {
                    label = "\(sec): \(sf.title)"
                } else if !sf.title.isEmpty {
                    label = sf.title
                } else if !sf.name.isEmpty {
                    label = sf.name
                } else {
                    label = "Field"
                }
                customFields.append(ImportedCustomField(name: label, value: sf.value, hidden: sf.isConcealed || sf.isTOTP))
            }

            switch typeName {
            case "webforms.WebForm", "passwords.Password":
                var username = ""
                var password = ""
                var totp: String?

                for ff in secureContents["fields"] as? [[String: Any]] ?? [] {
                    guard let val = extract1PIFStringValue(ff["value"]), !val.isEmpty else { continue }
                    let designation = ((ff["designation"] as? String) ?? "").lowercased()
                    let ftype = ((ff["type"] as? String) ?? "").uppercased()
                    let fname = ((ff["name"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    if designation == "username" && username.isEmpty {
                        username = val
                    } else if designation == "password" && password.isEmpty {
                        password = val
                    } else if ftype != "I" && ftype != "B" {
                        customFields.append(ImportedCustomField(
                            name: fname.isEmpty ? "Field" : fname,
                            value: val,
                            hidden: ftype == "P"
                        ))
                    }
                }
                if password.isEmpty, let p = secureContents["password"] as? String, !p.isEmpty {
                    password = p
                }
                if username.isEmpty, let u = secureContents["username"] as? String, !u.isEmpty {
                    username = u
                }
                for sf in sectionFields {
                    if sf.isTOTP && totp == nil {
                        totp = sf.value
                    } else {
                        appendSectionCustom(sf)
                    }
                }
                items.append(ImportedCipher(
                    name: title,
                    kind: .login,
                    folderName: folderName,
                    notes: notes,
                    favorite: favorite,
                    username: username,
                    password: password,
                    uris: uris,
                    totp: totp,
                    customFields: customFields,
                    tags: tags
                ))

            case "wallet.financial.CreditCard":
                var cardFields = [String: String]()
                let skipKeys: Set<String> = ["notesPlain", "sections", "fields", "URLs", "passwordHistory", "attachments"]
                for (k, v) in secureContents where !skipKeys.contains(k) {
                    guard let val = extract1PIFStringValue(v), !val.isEmpty else { continue }
                    map1PIFCardField(key: k, label: k, value: val, into: &cardFields, extra: &customFields)
                }
                for sf in sectionFields {
                    map1PIFCardField(key: sf.name, label: sf.title, value: sf.value, into: &cardFields, extra: &customFields)
                }
                items.append(ImportedCipher(
                    name: title,
                    kind: .card,
                    folderName: folderName,
                    notes: notes,
                    favorite: favorite,
                    cardFields: cardFields,
                    customFields: customFields,
                    tags: tags
                ))

            case "identities.Identity":
                var identityFields = [String: String]()
                let skipKeys: Set<String> = ["notesPlain", "sections", "fields", "URLs", "passwordHistory", "attachments"]
                for (k, v) in secureContents where !skipKeys.contains(k) {
                    if k == "address", let addr = v as? [String: Any] {
                        if let s = addr["street"] as? String, !s.isEmpty { identityFields["address1"] = s }
                        if let c = addr["city"] as? String, !c.isEmpty { identityFields["city"] = c }
                        if let st = addr["state"] as? String, !st.isEmpty { identityFields["state"] = st }
                        if let z = addr["zip"] as? String, !z.isEmpty { identityFields["postalCode"] = z }
                        if let co = addr["country"] as? String, !co.isEmpty { identityFields["country"] = co }
                        continue
                    }
                    guard let val = extract1PIFStringValue(v), !val.isEmpty else { continue }
                    map1PIFIdentityField(key: k, label: k, value: val, into: &identityFields, extra: &customFields)
                }
                for sf in sectionFields {
                    map1PIFIdentityField(key: sf.name, label: sf.title, value: sf.value, into: &identityFields, extra: &customFields)
                }
                items.append(ImportedCipher(
                    name: title,
                    kind: .identity,
                    folderName: folderName,
                    notes: notes,
                    favorite: favorite,
                    identityFields: identityFields,
                    customFields: customFields,
                    tags: tags
                ))

            default:
                if let catTag = categoryTagFor1PIFType(typeName) {
                    if !tags.contains(where: { $0.caseInsensitiveCompare(catTag) == .orderedSame }) {
                        tags.append(catTag)
                    }
                } else if typeName != "securenotes.SecureNote" && !typeName.isEmpty {
                    warnings.append(VaultImportWarning(
                        row: lineNo,
                        itemName: title,
                        message: "1Password type '\(typeName)' imported as Secure Note with custom fields."
                    ))
                }

                let skipKeys: Set<String> = [
                    "notesPlain", "sections", "fields", "URLs", "passwordHistory",
                    "attachments", "documentAttributes", "htmlAction", "htmlID", "htmlMethod", "htmlName"
                ]
                for k in secureContents.keys.sorted() where !skipKeys.contains(k) {
                    guard let val = extract1PIFStringValue(secureContents[k]), !val.isEmpty else { continue }
                    let low = k.lowercased()
                    let isSecret = low.contains("password") || low.contains("secret") || low.contains("pin") || low.contains("key") || low.contains("code")
                    customFields.append(ImportedCustomField(name: k, value: val, hidden: isSecret))
                }
                for sf in sectionFields {
                    appendSectionCustom(sf)
                }

                if isDocument && notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && customFields.isEmpty {
                    continue
                }

                items.append(ImportedCipher(
                    name: title,
                    kind: .note,
                    folderName: folderName,
                    notes: notes,
                    favorite: favorite,
                    customFields: customFields,
                    tags: tags
                ))
            }
        }

        if items.isEmpty { throw VaultImportError.noImportableItems }
        return (folders, items, warnings)
    }

    private static func extract1PIFStringValue(_ raw: Any?) -> String? {
        guard let raw else { return nil }
        if let s = raw as? String {
            let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }
        if let b = raw as? Bool {
            return b ? "true" : "false"
        }
        if let n = raw as? NSNumber {
            // Distinguish NSNumber booleans from integers/doubles.
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return n.boolValue ? "true" : "false"
            }
            return n.stringValue
        }
        if let addr = raw as? [String: Any] {
            let parts = ["street", "city", "state", "zip", "country"]
                .compactMap { (addr[$0] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            return parts.isEmpty ? nil : parts.joined(separator: ", ")
        }
        return nil
    }

    private static func map1PIFCardField(
        key: String,
        label: String,
        value: String,
        into card: inout [String: String],
        extra: inout [ImportedCustomField]
    ) {
        switch key.lowercased() {
        case "cardholder", "cardholder_name":
            if card["cardholderName"] == nil { card["cardholderName"] = value }
        case "ccnum", "number":
            if card["number"] == nil { card["number"] = value }
        case "cvv", "cvc", "code":
            if card["code"] == nil { card["code"] = value }
        case "type", "brand":
            if card["brand"] == nil { card["brand"] = value }
        case "expiry_mm":
            let stripped = value.drop(while: { $0 == "0" })
            if !stripped.isEmpty && card["expMonth"] == nil { card["expMonth"] = String(stripped) }
        case "expiry_yy":
            if card["expYear"] == nil { card["expYear"] = value }
        case "expiry":
            let digits = value.filter(\.isNumber)
            if digits.count == 6 {
                if card["expYear"] == nil { card["expYear"] = String(digits.prefix(4)) }
                if card["expMonth"] == nil { card["expMonth"] = String(Int(String(digits.suffix(2))) ?? 1) }
            } else {
                extra.append(ImportedCustomField(name: label.isEmpty ? "Expiry" : label, value: value, hidden: false))
            }
        case "bank":
            extra.append(ImportedCustomField(name: "Bank", value: value, hidden: false))
        default:
            let low = key.lowercased()
            let hidden = low.contains("pin") || low.contains("cvv") || low.contains("code")
            extra.append(ImportedCustomField(name: label.isEmpty ? key : label, value: value, hidden: hidden))
        }
    }

    private static func map1PIFIdentityField(
        key: String,
        label: String,
        value: String,
        into identity: inout [String: String],
        extra: inout [ImportedCustomField]
    ) {
        switch key.lowercased() {
        case "firstname", "first_name": identity["firstName"] = value
        case "initial", "middlename", "middle_name": identity["middleName"] = value
        case "lastname", "last_name": identity["lastName"] = value
        case "company": identity["company"] = value
        case "email": identity["email"] = value
        case "defphone", "phone", "cellphone", "homephone", "busphone":
            if identity["phone"] == nil { identity["phone"] = value }
            else { extra.append(ImportedCustomField(name: label.isEmpty ? key : label, value: value)) }
        case "username": identity["username"] = value
        case "ssn", "number": identity["ssn"] = value
        case "passport", "passport_number": identity["passportNumber"] = value
        case "license", "license_number": identity["licenseNumber"] = value
        case "address1", "address", "street":
            if identity["address1"] == nil { identity["address1"] = value }
        case "address2": identity["address2"] = value
        case "city": identity["city"] = value
        case "state": identity["state"] = value
        case "zip", "postalcode": identity["postalCode"] = value
        case "country": identity["country"] = value
        default:
            extra.append(ImportedCustomField(name: label.isEmpty ? key : label, value: value))
        }
    }

    private static func categoryTagFor1PIFType(_ typeName: String) -> String? {
        if typeName == "securenotes.SecureNote" { return nil }
        if typeName == "wallet.government.Passport" { return "1password/passport" }
        if typeName == "wallet.government.DriversLicense" { return "1password/drivers-license" }
        if typeName == "wallet.government.SsnUS" { return "1password/ssn" }
        if typeName.hasPrefix("wallet.government.") { return "1password/government" }
        if typeName.hasPrefix("wallet.membership.") { return "1password/membership" }
        if typeName.hasPrefix("wallet.financial.BankAccount") { return "1password/bank-account" }
        if typeName == "wallet.computer.License" { return "1password/software-license" }
        if typeName == "wallet.computer.Router" { return "1password/wireless-router" }
        if typeName == "wallet.computer.UnixServer" { return "1password/server" }
        if typeName == "wallet.computer.Database" { return "1password/database" }
        if typeName.hasPrefix("wallet.onlineservices.Email") { return "1password/email-account" }
        if typeName.hasPrefix("wallet.loyalty.") { return "1password/reward-program" }
        if typeName.hasPrefix("wallet.medical.") { return "1password/medical-record" }
        if typeName.lowercased() == "document" || typeName.lowercased() == "wallet.document" || typeName.hasSuffix(".Document") {
            return "1password/document"
        }
        return nil
    }

    // MARK: - Bitwarden JSON & Claviger Decrypted JSON Parser

    private static func parseBitwardenJSON(data: Data) throws -> ([String], [ImportedCipher], [VaultImportWarning]) {
        let clean = stripUTF8BOM(data)
        guard let root = try? JSONSerialization.jsonObject(with: clean) as? [String: Any] else {
            throw VaultImportError.malformedJSON("Top-level JSON must be an object.")
        }
        if root["encrypted"] as? Bool == true {
            throw VaultImportError.encryptedExportUnsupported
        }
        guard let rawItems = root["items"] as? [[String: Any]] else {
            throw VaultImportError.malformedJSON("Missing \"items\" array.")
        }

        var folderMap = [String: String]()
        var folders = [String]()
        for folder in root["folders"] as? [[String: Any]] ?? [] {
            guard let name = (folder["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else { continue }
            folders.append(name)
            if let fid = folder["id"] as? String, !fid.isEmpty {
                folderMap[fid] = name
            }
        }

        let isClavigerFormat = (root["format"] as? String) == "claviger-full-export-v1"
        var items = [ImportedCipher]()
        var warnings = [VaultImportWarning]()

        for (idx, raw) in rawItems.enumerated() {
            let name = ((raw["name"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedName = name.isEmpty ? "Untitled Item" : name
            let folderName = (raw["folderId"] as? String).flatMap { folderMap[$0] }
            let favorite = (raw["favorite"] as? Bool) ?? false
            let reprompt = (raw["reprompt"] as? Bool) ?? ((raw["reprompt"] as? Int ?? 0) != 0)

            if isClavigerFormat {
                let kindStr = (raw["kind"] as? String) ?? "login"
                let kind = ItemKind(rawValue: kindStr) ?? .login
                var notes = ""
                var username = ""
                var password = ""
                var cardFields = [String: String]()
                var identityFields = [String: String]()
                var sshKeyFields = [String: String]()
                var customFields = [ImportedCustomField]()
                var uris = (raw["credentialURIs"] as? [[String: Any]] ?? []).compactMap { $0["uri"] as? String }.filter { !$0.isEmpty }
                let totp = (raw["totp"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)

                for field in raw["fields"] as? [[String: Any]] ?? [] {
                    let fid = (field["id"] as? String) ?? ""
                    let label = (field["label"] as? String) ?? fid
                    let value = (field["value"] as? String) ?? ""
                    let secret = (field["secret"] as? Bool) ?? false
                    guard !value.isEmpty else { continue }
                    if fid == "notes" { notes = value }
                    else if kind == .login && fid == "username" { username = value }
                    else if kind == .login && fid == "password" { password = value }
                    else if kind == .login && fid.hasPrefix("uri-") {
                        if !uris.contains(value) { uris.append(value) }
                    } else if kind == .card && ["cardholderName", "brand", "number", "expMonth", "expYear", "code"].contains(fid) {
                        cardFields[fid] = value
                    } else if kind == .identity && NewPersonalDetails.Kind.identity.allowedKeys.contains(fid) {
                        identityFields[fid] = value
                    } else if kind == .sshKey && ["privateKey", "publicKey", "keyFingerprint"].contains(fid) {
                        sshKeyFields[fid] = value
                    } else {
                        customFields.append(ImportedCustomField(name: label, value: value, hidden: secret))
                    }
                }

                items.append(ImportedCipher(
                    name: resolvedName,
                    kind: kind,
                    folderName: folderName,
                    notes: notes,
                    favorite: favorite,
                    reprompt: reprompt,
                    username: username,
                    password: password,
                    uris: uris,
                    totp: totp?.isEmpty == false ? totp : nil,
                    cardFields: cardFields,
                    identityFields: identityFields,
                    sshKeyFields: sshKeyFields,
                    customFields: customFields
                ))
                continue
            }

            // Standard Bitwarden JSON export
            let typeInt = (raw["type"] as? Int) ?? 1
            let kind: ItemKind
            switch typeInt {
            case 1: kind = .login
            case 2: kind = .note
            case 3: kind = .card
            case 4: kind = .identity
            case 5: kind = .sshKey
            default:
                warnings.append(VaultImportWarning(row: idx + 1, itemName: resolvedName, message: "Unknown Bitwarden item type \(typeInt); imported as Secure Note."))
                kind = .note
            }

            let notes = (raw["notes"] as? String) ?? ""
            var username = ""
            var password = ""
            var uris = [String]()
            var totp: String?
            if let login = raw["login"] as? [String: Any] {
                username = (login["username"] as? String) ?? ""
                password = (login["password"] as? String) ?? ""
                if let t = (login["totp"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty {
                    totp = t
                }
                for entry in login["uris"] as? [[String: Any]] ?? [] {
                    if let u = (entry["uri"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !u.isEmpty {
                        uris.append(u)
                    }
                }
            }

            var cardFields = [String: String]()
            if let card = raw["card"] as? [String: Any] {
                for key in ["cardholderName", "brand", "number", "expMonth", "expYear", "code"] {
                    if let v = card[key] as? String, !v.isEmpty { cardFields[key] = v }
                }
            }

            var identityFields = [String: String]()
            if let identity = raw["identity"] as? [String: Any] {
                for key in NewPersonalDetails.Kind.identity.allowedKeys {
                    if let v = identity[key] as? String, !v.isEmpty { identityFields[key] = v }
                }
            }

            var sshKeyFields = [String: String]()
            if let ssh = raw["sshKey"] as? [String: Any] {
                for key in ["privateKey", "publicKey", "keyFingerprint"] {
                    if let v = ssh[key] as? String, !v.isEmpty { sshKeyFields[key] = v }
                }
            }

            var customFields = [ImportedCustomField]()
            for field in raw["fields"] as? [[String: Any]] ?? [] {
                let fname = ((field["name"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let fval = (field["value"] as? String) ?? ""
                let ftype = (field["type"] as? Int) ?? 0
                if !fname.isEmpty || !fval.isEmpty {
                    customFields.append(ImportedCustomField(name: fname.isEmpty ? "Field" : fname, value: fval, hidden: ftype == 1))
                }
            }

            items.append(ImportedCipher(
                name: resolvedName,
                kind: kind,
                folderName: folderName,
                notes: notes,
                favorite: favorite,
                reprompt: reprompt,
                username: username,
                password: password,
                uris: uris,
                totp: totp,
                cardFields: cardFields,
                identityFields: identityFields,
                sshKeyFields: sshKeyFields,
                customFields: customFields
            ))
        }

        if items.isEmpty { throw VaultImportError.noImportableItems }
        return (folders, items, warnings)
    }

    // MARK: - CSV Parsers (Bitwarden, Chrome/Edge/Brave, Apple Passwords)

    private static func parseBitwardenCSV(data: Data) throws -> ([String], [ImportedCipher], [VaultImportWarning]) {
        let rows = try decodeCSVRows(data)
        guard let header = rows.first else { throw VaultImportError.malformedCSV("Missing CSV header row.") }
        let idx = csvHeaderMap(header)
        guard idx["name"] != nil || idx["login_username"] != nil else {
            throw VaultImportError.malformedCSV("Missing Bitwarden CSV columns (expected name, login_username, login_password).")
        }

        var folders = [String]()
        var items = [ImportedCipher]()
        var warnings = [VaultImportWarning]()

        for (rowOffset, row) in rows.dropFirst().enumerated() {
            let lineNum = rowOffset + 2
            let folder = cell(row, idx["folder"]).trimmingCharacters(in: .whitespacesAndNewlines)
            let typeStr = cell(row, idx["type"]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let name = cell(row, idx["name"]).trimmingCharacters(in: .whitespacesAndNewlines)
            let notes = cell(row, idx["notes"])
            let fieldsRaw = cell(row, idx["fields"])
            let favorite = ["1", "true", "yes"].contains(cell(row, idx["favorite"]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
            let reprompt = ["1", "true", "yes"].contains(cell(row, idx["reprompt"]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
            let uriRaw = cell(row, idx["login_uri"])
            let username = cell(row, idx["login_username"])
            let password = cell(row, idx["login_password"])
            let totpRaw = cell(row, idx["login_totp"]).trimmingCharacters(in: .whitespacesAndNewlines)

            if name.isEmpty && username.isEmpty && password.isEmpty && notes.isEmpty {
                continue
            }

            let kind: ItemKind = (typeStr == "note" || typeStr == "securenote") ? .note : .login
            let uris = uriRaw
                .split(separator: ",")
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }

            var customFields = [ImportedCustomField]()
            if !fieldsRaw.isEmpty {
                for line in fieldsRaw.components(separatedBy: .newlines) {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.isEmpty else { continue }
                    if let colon = trimmed.firstIndex(of: ":") {
                        let k = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                        let v = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                        customFields.append(ImportedCustomField(name: k.isEmpty ? "Field" : k, value: v, hidden: false))
                    } else {
                        customFields.append(ImportedCustomField(name: "Field", value: trimmed, hidden: false))
                    }
                }
            }

            let resolvedName = name.isEmpty ? (normalizedHost(for: uris.first ?? "") ?? "Untitled Row \(lineNum)") : name
            if kind == .login && username.isEmpty && password.isEmpty && uris.isEmpty {
                warnings.append(VaultImportWarning(row: lineNum, itemName: resolvedName, message: "Login has no username, password, or URL."))
            }
            if !folder.isEmpty { folders.append(folder) }

            items.append(ImportedCipher(
                name: resolvedName,
                kind: kind,
                folderName: folder.isEmpty ? nil : folder,
                notes: notes,
                favorite: favorite,
                reprompt: reprompt,
                username: username,
                password: password,
                uris: uris,
                totp: totpRaw.isEmpty ? nil : totpRaw,
                customFields: customFields
            ))
        }

        if items.isEmpty { throw VaultImportError.noImportableItems }
        return (folders, items, warnings)
    }

    private static func parseChromeCSV(data: Data) throws -> ([String], [ImportedCipher], [VaultImportWarning]) {
        let rows = try decodeCSVRows(data)
        guard let header = rows.first else { throw VaultImportError.malformedCSV("Missing CSV header row.") }
        let idx = csvHeaderMap(header)
        guard idx["url"] != nil && idx["username"] != nil && idx["password"] != nil else {
            throw VaultImportError.malformedCSV("Missing Chrome/Edge/Brave CSV columns (expected name, url, username, password).")
        }

        var items = [ImportedCipher]()
        var warnings = [VaultImportWarning]()

        for (rowOffset, row) in rows.dropFirst().enumerated() {
            let lineNum = rowOffset + 2
            let name = cell(row, idx["name"]).trimmingCharacters(in: .whitespacesAndNewlines)
            let url = cell(row, idx["url"]).trimmingCharacters(in: .whitespacesAndNewlines)
            let username = cell(row, idx["username"])
            let password = cell(row, idx["password"])
            let note = cell(row, idx["note"] ?? idx["notes"])

            if name.isEmpty && url.isEmpty && username.isEmpty && password.isEmpty {
                continue
            }
            let resolvedName = name.isEmpty ? (normalizedHost(for: url) ?? "Imported Login \(lineNum)") : name
            if password.isEmpty {
                warnings.append(VaultImportWarning(row: lineNum, itemName: resolvedName, message: "Row has an empty password."))
            }
            items.append(ImportedCipher(
                name: resolvedName,
                kind: .login,
                notes: note,
                username: username,
                password: password,
                uris: url.isEmpty ? [] : [url]
            ))
        }

        if items.isEmpty { throw VaultImportError.noImportableItems }
        return ([], items, warnings)
    }

    private static func parseApplePasswordsCSV(data: Data) throws -> ([String], [ImportedCipher], [VaultImportWarning]) {
        let rows = try decodeCSVRows(data)
        guard let header = rows.first else { throw VaultImportError.malformedCSV("Missing CSV header row.") }
        let idx = csvHeaderMap(header)
        guard idx["title"] != nil && idx["url"] != nil && idx["username"] != nil && idx["password"] != nil else {
            throw VaultImportError.malformedCSV("Missing Apple Passwords CSV columns (expected Title, URL, Username, Password, Notes, OTPAuth).")
        }

        var items = [ImportedCipher]()
        var warnings = [VaultImportWarning]()

        for (rowOffset, row) in rows.dropFirst().enumerated() {
            let lineNum = rowOffset + 2
            let title = cell(row, idx["title"]).trimmingCharacters(in: .whitespacesAndNewlines)
            let url = cell(row, idx["url"]).trimmingCharacters(in: .whitespacesAndNewlines)
            let username = cell(row, idx["username"])
            let password = cell(row, idx["password"])
            let notes = cell(row, idx["notes"])
            let otp = cell(row, idx["otpauth"]).trimmingCharacters(in: .whitespacesAndNewlines)

            if title.isEmpty && url.isEmpty && username.isEmpty && password.isEmpty {
                continue
            }
            let resolvedName = title.isEmpty ? (normalizedHost(for: url) ?? "Apple Password \(lineNum)") : title
            if password.isEmpty && otp.isEmpty {
                warnings.append(VaultImportWarning(row: lineNum, itemName: resolvedName, message: "Row has no password or verification code."))
            }
            items.append(ImportedCipher(
                name: resolvedName,
                kind: .login,
                notes: notes,
                username: username,
                password: password,
                uris: url.isEmpty ? [] : [url],
                totp: otp.isEmpty ? nil : otp
            ))
        }

        if items.isEmpty { throw VaultImportError.noImportableItems }
        return ([], items, warnings)
    }

    // MARK: - RFC 4180 CSV Utilities

    private static func stripUTF8BOM(_ data: Data) -> Data {
        if data.count >= 3, data[0] == 0xEF, data[1] == 0xBB, data[2] == 0xBF {
            return data.subdata(in: 3..<data.count)
        }
        return data
    }

    private static func decodeCSVRows(_ data: Data) throws -> [[String]] {
        let clean = stripUTF8BOM(data)
        guard let text = String(data: clean, encoding: .utf8) else {
            throw VaultImportError.malformedCSV("File is not valid UTF-8 text.")
        }
        return parseRFC4180CSV(text)
    }

    private static func firstCSVRow(in text: String) -> [String] {
        var row = [String]()
        var field = ""
        var inQuotes = false
        let chars = Array(text)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if inQuotes {
                if c == "\"" {
                    if i + 1 < chars.count && chars[i + 1] == "\"" {
                        field.append("\"")
                        i += 2
                        continue
                    } else {
                        inQuotes = false
                    }
                } else {
                    field.append(c)
                }
            } else {
                if c == "\"" && field.isEmpty {
                    inQuotes = true
                } else if c == "," {
                    row.append(field)
                    field = ""
                } else if c == "\n" || c == "\r" {
                    row.append(field)
                    return row
                } else {
                    field.append(c)
                }
            }
            i += 1
        }
        if !field.isEmpty || !row.isEmpty { row.append(field) }
        return row
    }

    static func parseRFC4180CSV(_ text: String) -> [[String]] {
        var rows = [[String]]()
        var currentRow = [String]()
        var field = ""
        var inQuotes = false
        let chars = Array(text)
        var i = 0

        while i < chars.count {
            let c = chars[i]
            if inQuotes {
                if c == "\"" {
                    if i + 1 < chars.count && chars[i + 1] == "\"" {
                        field.append("\"")
                        i += 2
                        continue
                    } else {
                        inQuotes = false
                    }
                } else {
                    field.append(c)
                }
            } else {
                if c == "\"" && field.isEmpty {
                    inQuotes = true
                } else if c == "," {
                    currentRow.append(field)
                    field = ""
                } else if c == "\r" {
                    if i + 1 < chars.count && chars[i + 1] == "\n" {
                        i += 1
                    }
                    currentRow.append(field)
                    field = ""
                    if currentRow.contains(where: { !$0.isEmpty }) {
                        rows.append(currentRow)
                    }
                    currentRow = []
                } else if c == "\n" {
                    currentRow.append(field)
                    field = ""
                    if currentRow.contains(where: { !$0.isEmpty }) {
                        rows.append(currentRow)
                    }
                    currentRow = []
                } else {
                    field.append(c)
                }
            }
            i += 1
        }

        if !field.isEmpty || !currentRow.isEmpty {
            currentRow.append(field)
            if currentRow.contains(where: { !$0.isEmpty }) {
                rows.append(currentRow)
            }
        }
        return rows
    }

    private static func csvHeaderMap(_ header: [String]) -> [String: Int] {
        var map = [String: Int]()
        for (i, raw) in header.enumerated() {
            let normalized = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !normalized.isEmpty, map[normalized] == nil {
                map[normalized] = i
            }
        }
        return map
    }

    private static func cell(_ row: [String], _ index: Int?) -> String {
        guard let index, index >= 0, index < row.count else { return "" }
        return row[index]
    }
}
