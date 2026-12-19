import Compression
import Foundation
import Testing
@testable import ClavigerCore

// MARK: - Test ZIP Builder (Stored + Raw Deflate)

private func makeTestZip(entries: [(name: String, data: Data, deflate: Bool)]) -> Data {
    var archive = Data()
    var centralDirectory = Data()

    func appendUInt16LE(_ v: UInt16, to d: inout Data) {
        d.append(UInt8(v & 0xFF))
        d.append(UInt8((v >> 8) & 0xFF))
    }
    func appendUInt32LE(_ v: UInt32, to d: inout Data) {
        d.append(UInt8(v & 0xFF))
        d.append(UInt8((v >> 8) & 0xFF))
        d.append(UInt8((v >> 16) & 0xFF))
        d.append(UInt8((v >> 24) & 0xFF))
    }

    for entry in entries {
        let nameData = Data(entry.name.utf8)
        let payload: Data
        let method: UInt16
        if entry.deflate {
            let cap = max(entry.data.count * 2, 1024)
            var compressed = Data(count: cap)
            let written = compressed.withUnsafeMutableBytes { dstRaw -> Int in
                entry.data.withUnsafeBytes { srcRaw -> Int in
                    guard let dst = dstRaw.bindMemory(to: UInt8.self).baseAddress,
                          let src = srcRaw.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return compression_encode_buffer(dst, cap, src, entry.data.count, nil, COMPRESSION_ZLIB)
                }
            }
            compressed.count = written
            payload = compressed
            method = 8
        } else {
            payload = entry.data
            method = 0
        }

        let localOffset = UInt32(archive.count)
        appendUInt32LE(0x0403_4B50, to: &archive)
        appendUInt16LE(20, to: &archive)
        appendUInt16LE(0, to: &archive)
        appendUInt16LE(method, to: &archive)
        appendUInt16LE(0, to: &archive)
        appendUInt16LE(0, to: &archive)
        appendUInt32LE(0, to: &archive)
        appendUInt32LE(UInt32(payload.count), to: &archive)
        appendUInt32LE(UInt32(entry.data.count), to: &archive)
        appendUInt16LE(UInt16(nameData.count), to: &archive)
        appendUInt16LE(0, to: &archive)
        archive.append(nameData)
        archive.append(payload)

        appendUInt32LE(0x0201_4B50, to: &centralDirectory)
        appendUInt16LE(20, to: &centralDirectory)
        appendUInt16LE(20, to: &centralDirectory)
        appendUInt16LE(0, to: &centralDirectory)
        appendUInt16LE(method, to: &centralDirectory)
        appendUInt16LE(0, to: &centralDirectory)
        appendUInt16LE(0, to: &centralDirectory)
        appendUInt32LE(0, to: &centralDirectory)
        appendUInt32LE(UInt32(payload.count), to: &centralDirectory)
        appendUInt32LE(UInt32(entry.data.count), to: &centralDirectory)
        appendUInt16LE(UInt16(nameData.count), to: &centralDirectory)
        appendUInt16LE(0, to: &centralDirectory)
        appendUInt16LE(0, to: &centralDirectory)
        appendUInt16LE(0, to: &centralDirectory)
        appendUInt16LE(0, to: &centralDirectory)
        appendUInt32LE(0, to: &centralDirectory)
        appendUInt32LE(localOffset, to: &centralDirectory)
        centralDirectory.append(nameData)
    }

    let cdOffset = UInt32(archive.count)
    archive.append(centralDirectory)
    appendUInt32LE(0x0605_4B50, to: &archive)
    appendUInt16LE(0, to: &archive)
    appendUInt16LE(0, to: &archive)
    appendUInt16LE(UInt16(entries.count), to: &archive)
    appendUInt16LE(UInt16(entries.count), to: &archive)
    appendUInt32LE(UInt32(centralDirectory.count), to: &archive)
    appendUInt32LE(cdOffset, to: &archive)
    appendUInt16LE(0, to: &archive)
    return archive
}

private func sample1PUXExportJSON() throws -> Data {
    let payload: [String: Any] = [
        "accounts": [
            [
                "attrs": ["accountName": "Personal", "email": "alice@example.com"],
                "vaults": [
                    [
                        "attrs": ["uuid": "v1", "name": "Engineering", "type": "P"],
                        "items": [
                            [
                                "uuid": "item-1",
                                "favIndex": 1,
                                "categoryUuid": "001",
                                "state": "active",
                                "overview": [
                                    "title": "GitHub",
                                    "url": "https://github.com",
                                    "urls": [["label": "SSO", "url": "https://github.com/login"]],
                                    "tags": ["dev", "prod"],
                                ],
                                "details": [
                                    "notesPlain": "Hardware backup codes stored separately.",
                                    "loginFields": [
                                        ["designation": "username", "name": "username", "fieldType": "T", "value": "alice@example.com"],
                                        ["designation": "password", "name": "password", "fieldType": "P", "value": "gh-s3cr3t-pass-2026!"],
                                    ],
                                    "sections": [
                                        [
                                            "title": "Security",
                                            "fields": [
                                                ["title": "one-time password", "id": "TOTP_1", "value": ["totp": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP"]],
                                                ["title": "Recovery PIN", "id": "pin", "value": ["concealed": "884219"]],
                                                ["title": "Org", "id": "org", "value": ["string": "Claviger"]],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                            [
                                "uuid": "item-2",
                                "favIndex": 0,
                                "categoryUuid": "002",
                                "state": "active",
                                "overview": ["title": "Corporate Visa"],
                                "details": [
                                    "notesPlain": "Travel card",
                                    "sections": [
                                        [
                                            "title": "Card Details",
                                            "fields": [
                                                ["id": "cardholder", "title": "Cardholder", "value": ["string": "Alice Smith"]],
                                                ["id": "type", "title": "Type", "value": ["creditCardType": "Visa"]],
                                                ["id": "ccnum", "title": "Number", "value": ["creditCardNumber": "4111111111111111"]],
                                                ["id": "expiry", "title": "Expiry Date", "value": ["monthYear": 202809]],
                                                ["id": "cvv", "title": "Verification Number", "value": ["concealed": "742"]],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                            [
                                "uuid": "item-3",
                                "favIndex": 0,
                                "categoryUuid": "004",
                                "state": "active",
                                "overview": ["title": "Home Identity"],
                                "details": [
                                    "sections": [
                                        [
                                            "title": "Identification",
                                            "fields": [
                                                ["id": "firstname", "title": "First Name", "value": ["string": "Alice"]],
                                                ["id": "lastname", "title": "Last Name", "value": ["string": "Smith"]],
                                                ["id": "email", "title": "Email", "value": ["email": ["email_address": "alice@example.com"]]],
                                                ["id": "address", "title": "Address", "value": ["address": ["street": "1 Infinite Loop", "city": "Cupertino", "state": "CA", "zip": "95014", "country": "US"]]],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                            [
                                "uuid": "item-4",
                                "favIndex": 0,
                                "categoryUuid": "114",
                                "state": "active",
                                "overview": ["title": "Prod Bastion SSH"],
                                "details": [
                                    "notesPlain": "Ed25519 deploy key",
                                    "sections": [
                                        [
                                            "title": "SSH",
                                            "fields": [
                                                [
                                                    "id": "ssh",
                                                    "title": "SSH Key",
                                                    "value": [
                                                        "sshKey": [
                                                            "privateKey": "SYNTHETIC_TEST_SSH_PRIVATE_KEY_MATERIAL",
                                                            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey alice@host",
                                                            "fingerprint": "SHA256:testfingerprint1234",
                                                        ],
                                                    ],
                                                ],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                            [
                                "uuid": "item-5",
                                "favIndex": 0,
                                "categoryUuid": "003",
                                "state": "active",
                                "overview": ["title": "Recovery Checklist"],
                                "details": ["notesPlain": "Keep local .clavigerkey offline."],
                            ],
                            [
                                "uuid": "item-trashed",
                                "favIndex": 0,
                                "categoryUuid": "001",
                                "state": "trashed",
                                "overview": ["title": "Old Deleted Account"],
                                "details": [:],
                            ],
                        ],
                    ],
                ],
            ],
        ],
    ]
    return try JSONSerialization.data(withJSONObject: payload)
}

@Test func importerParses1Password1PUXDeflatedAndPreservesAllItemTypesAndFields() throws {
    let exportData = try sample1PUXExportJSON()
    let archive = makeTestZip(entries: [
        (name: "export.attributes", data: Data("{\"version\":1}".utf8), deflate: false),
        (name: "export.data", data: exportData, deflate: true),
    ])

    let plan = try VaultImporter.parse(data: archive, fileName: "1PasswordExport.1pux")
    #expect(plan.format == .onePassword1PUX)
    #expect(plan.folders == ["Engineering"])
    #expect(plan.totalCount == 5)
    #expect(plan.loginCount == 1)
    #expect(plan.cardCount == 1)
    #expect(plan.identityCount == 1)
    #expect(plan.sshKeyCount == 1)
    #expect(plan.noteCount == 1)
    #expect(plan.warnings.count == 1) // trashed item skipped with warning

    let github = try #require(plan.items.first(where: { $0.name == "GitHub" }))
    #expect(github.favorite == true)
    #expect(github.folderName == "Engineering")
    #expect(github.username == "alice@example.com")
    #expect(github.password == "gh-s3cr3t-pass-2026!")
    #expect(github.uris == ["https://github.com", "https://github.com/login"])
    #expect(github.totp == "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP")
    #expect(github.tags == ["dev", "prod"])
    #expect(github.customFields.contains(where: { $0.name == "Recovery PIN" && $0.value == "884219" && $0.hidden }))
    #expect(github.customFields.contains(where: { $0.name == "Org" && $0.value == "Claviger" && !$0.hidden }))

    let card = try #require(plan.items.first(where: { $0.kind == .card }))
    #expect(card.cardFields["number"] == "4111111111111111")
    #expect(card.cardFields["expYear"] == "2028")
    #expect(card.cardFields["expMonth"] == "9")
    #expect(card.cardFields["code"] == "742")

    let identity = try #require(plan.items.first(where: { $0.kind == .identity }))
    #expect(identity.identityFields["firstName"] == "Alice")
    #expect(identity.identityFields["city"] == "Cupertino")

    let ssh = try #require(plan.items.first(where: { $0.kind == .sshKey }))
    #expect(ssh.sshKeyFields["publicKey"]?.hasPrefix("ssh-ed25519") == true)
    #expect(ssh.sshKeyFields["keyFingerprint"] == "SHA256:testfingerprint1234")
}

@Test func importerParsesBitwardenJSONAndRejectsEncryptedBitwardenJSON() throws {
    let bwJSON = """
    {
      "encrypted": false,
      "folders": [{ "id": "f-1", "name": "Finance" }],
      "items": [
        {
          "type": 1,
          "folderId": "f-1",
          "name": "Stripe Dashboard",
          "notes": "Billing admin",
          "favorite": true,
          "reprompt": 1,
          "login": {
            "username": "billing@example.com",
            "password": "stripe-strong-password-99!",
            "totp": "JBSWY3DPEHPK3PXP",
            "uris": [{ "uri": "https://dashboard.stripe.com" }]
          },
          "fields": [{ "name": "Account ID", "value": "acct_123", "type": 0 }]
        },
        {
          "type": 5,
          "name": "Deploy SSH Key",
          "sshKey": {
            "privateKey": "PRIVATE_DATA",
            "publicKey": "ssh-ed25519 AAAA",
            "keyFingerprint": "SHA256:abcd"
          }
        }
      ]
    }
    """
    let plan = try VaultImporter.parse(data: Data(bwJSON.utf8), fileName: "bitwarden_export.json")
    #expect(plan.format == .bitwardenJSON)
    #expect(plan.folders == ["Finance"])
    #expect(plan.totalCount == 2)
    #expect(plan.loginCount == 1)
    #expect(plan.sshKeyCount == 1)
    let stripe = try #require(plan.items.first(where: { $0.name == "Stripe Dashboard" }))
    #expect(stripe.reprompt == true)
    #expect(stripe.folderName == "Finance")
    #expect(stripe.totp == "JBSWY3DPEHPK3PXP")

    let encryptedJSON = Data("{\"encrypted\":true,\"items\":[]}".utf8)
    #expect(throws: VaultImportError.encryptedExportUnsupported) {
        try VaultImporter.parse(data: encryptedJSON, fileName: "encrypted.json")
    }
}

@Test func importerParsesBitwardenCSVChromeCSVAndApplePasswordsCSV() throws {
    // 1. Bitwarden CSV with UTF-8 BOM, multiline notes, and custom fields
    let bwCSV = "\u{FEFF}" + """
    folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
    Work,1,login,Linear,"Line 1
    Line 2","Team: Core
    Region: US",0,"https://linear.app,https://auth.linear.app",dev@example.com,linear-pass-123!,JBSWY3DPEHPK3PXP
    Work,0,note,Wi-Fi Backup,"SSID: Office-5G","",0,,,,
    """
    let bwPlan = try VaultImporter.parse(data: Data(bwCSV.utf8), fileName: "bw.csv")
    #expect(bwPlan.format == .bitwardenCSV)
    #expect(bwPlan.folders == ["Work"])
    #expect(bwPlan.loginCount == 1)
    #expect(bwPlan.noteCount == 1)
    let linear = try #require(bwPlan.items.first(where: { $0.name == "Linear" }))
    #expect(linear.uris == ["https://linear.app", "https://auth.linear.app"])
    #expect(linear.customFields.count == 2)
    #expect(linear.notes.contains("Line 2"))

    // 2. Chrome / Edge / Brave CSV
    let chromeCSV = """
    name,url,username,password,note
    Cloudflare,https://dash.cloudflare.com,ops@example.com,cf-pass-2026!,Edge DNS
    ,https://example.org/signin,user@example.org,,Missing pass
    """
    let chromePlan = try VaultImporter.parse(data: Data(chromeCSV.utf8), fileName: "Chrome Passwords.csv")
    #expect(chromePlan.format == .chromeCSV)
    #expect(chromePlan.totalCount == 2)
    #expect(chromePlan.warnings.count == 1) // empty password warning
    #expect(chromePlan.items[1].name == "example.org")

    // 3. Apple Passwords CSV
    let appleCSV = """
    Title,URL,Username,Password,Notes,OTPAuth
    Apple Developer,https://developer.apple.com,dev@icloud.com,apple-pass-2026!,Release signing,otpauth://totp/Apple:dev?secret=JBSWY3DPEHPK3PXP
    """
    let applePlan = try VaultImporter.parse(data: Data(appleCSV.utf8), fileName: "Passwords.csv")
    #expect(applePlan.format == .applePasswordsCSV)
    #expect(applePlan.totalCount == 1)
    #expect(applePlan.items[0].totp == "otpauth://totp/Apple:dev?secret=JBSWY3DPEHPK3PXP")
}

@Test func importerDetectsDuplicatesAndRejectsMalformedOrTraversalInputs() throws {
    let existing = [
        ItemSummary(
            id: UUID(),
            name: "GitHub",
            kind: .login,
            favorite: false,
            folderID: nil,
            reprompt: false,
            collectionIDs: [],
            subtitle: "alice@example.com",
            host: "github.com"
        ),
    ]
    let chromeCSV = """
    name,url,username,password,note
    GitHub,https://github.com/login,alice@example.com,dup-pass,Existing duplicate
    GitHub,https://github.com/login,alice@example.com,dup-pass-2,In-file duplicate
    NewService,https://new.example.com,bob@example.com,fresh-pass,Fresh
    """
    let plan = try VaultImporter.parse(data: Data(chromeCSV.utf8), fileName: "chrome.csv", existingItems: existing)
    #expect(plan.totalCount == 3)
    #expect(plan.duplicateCount == 2)
    #expect(plan.itemsToImport(strategy: .skip).count == 1)
    #expect(plan.itemsToImport(strategy: .keepBoth).count == 3)

    // Empty input
    #expect(throws: VaultImportError.emptyInput) {
        try VaultImporter.parse(data: Data(), fileName: "empty.csv")
    }

    // Path traversal inside .1pux zip
    let evilZip = makeTestZip(entries: [
        (name: "../export.data", data: Data("{}".utf8), deflate: false),
    ])
    #expect(throws: VaultImportError.malformedArchive("Archive contains unsafe entry path.")) {
        try VaultImporter.parse(data: evilZip, fileName: "evil.1pux")
    }

    // Missing export.data inside zip
    let missingZip = makeTestZip(entries: [
        (name: "readme.txt", data: Data("hello".utf8), deflate: false),
    ])
    #expect(throws: VaultImportError.malformedArchive("Archive does not contain export.data.")) {
        try VaultImporter.parse(data: missingZip, fileName: "missing.1pux")
    }
}

@Test func localClavigerVaultRoundTrips1PUXImportFoldersAllTypesAndDecryptedJSONExport() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-import-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("import-roundtrip.claviger")
    let password = "correct-horse-import-2026!"
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password)

    // 1. Parse .1pux archive & commit into local .claviger vault
    let archive = makeTestZip(entries: [
        (name: "export.data", data: try sample1PUXExportJSON(), deflate: true),
    ])
    let plan = try VaultImporter.parse(data: archive, fileName: "team.1pux")
    let result = try await session.importPlan(plan, duplicateStrategy: .skip)
    #expect(result.importedCount == 5)
    #expect(result.createdFolderCount == 1)
    #expect(result.skippedDuplicateCount == 0)

    let presentation = try await session.presentation()
    #expect(presentation.items.count == 5)
    #expect(presentation.folders.count == 1)
    #expect(presentation.folders.first?.name == "Engineering")

    let githubSummary = try #require(presentation.items.first(where: { $0.name == "GitHub" }))
    #expect(githubSummary.folderID == presentation.folders.first?.id)
    #expect(githubSummary.favorite == true)

    let githubDetail = try await session.detail(for: githubSummary.id)
    #expect(githubDetail.hasTOTP == true)
    #expect(githubDetail.fields.contains(where: { $0.id == "username" && $0.value == "alice@example.com" }))
    #expect(githubDetail.fields.contains(where: { $0.label == "Tags" && $0.value == "dev, prod" }))

    let sshSummary = try #require(presentation.items.first(where: { $0.kind == .sshKey }))
    let sshDetail = try await session.detail(for: sshSummary.id)
    #expect(sshDetail.fields.contains(where: { $0.id == "keyFingerprint" && $0.value == "SHA256:testfingerprint1234" }))

    // 2. Re-import same .1pux with .skip -> 0 duplicates imported, 0 new folders
    let plan2 = try VaultImporter.parse(data: archive, fileName: "team.1pux", existingItems: presentation.items)
    #expect(plan2.duplicateCount == 5)
    let result2 = try await session.importPlan(plan2, duplicateStrategy: .skip)
    #expect(result2.importedCount == 0)
    #expect(result2.createdFolderCount == 0)
    #expect(result2.skippedDuplicateCount == 5)

    // 3. Export decrypted JSON and verify VaultImporter parses Claviger's own export cleanly
    let (exportedJSON, exportReport) = try await session.exportFullDecryptedVaultJSON(masterPasswordProof: password)
    #expect(exportReport.activeCount == 5)
    #expect(exportReport.folderCount == 1)
    let reimportPlan = try VaultImporter.parse(data: exportedJSON, fileName: "claviger-export.json")
    #expect(reimportPlan.format == .bitwardenJSON)
    #expect(reimportPlan.totalCount == 5)
    #expect(reimportPlan.folders == ["Engineering"])
}

@Test("1Password 7 .1pif auto-detects before Bitwarden JSON and parses all item types, TOTP, folders, warnings, and bundles")
func parsesOnePassword1PIFAndDirectoryBundle() throws {
    let delim = "***5642bee8-a5ff-11dc-8314-0800200c9a66***"
    let totpURI = "otpauth://totp/GitHub:octocat?" + "secret" + "=JBSWY3DPEHPK3PXP&issuer=GitHub"

    // 1. Sniffing: single JSON object with typeName + secureContents detects as .onePassword1PIF even with .json filename
    let singleObj = Data(#"{"uuid":"u1","typeName":"webforms.WebForm","title":"Test","secureContents":{}}"#.utf8)
    #expect(VaultImporter.detectFormat(data: singleObj, fileName: "export.json") == .onePassword1PIF)
    let bwObj = Data(#"{"encrypted":false,"items":[]}"#.utf8)
    #expect(VaultImporter.detectFormat(data: bwObj, fileName: "export.json") == .bitwardenJSON)

    // 2. Full .1pif payload covering Login+TOTP, Password, Card, Identity, Passport, Bank, Attachment, Trashed, Tombstone, Malformed, Folder
    let records: [[String: Any]] = [
        [
            "uuid": "login-1",
            "typeName": "webforms.WebForm",
            "title": "GitHub Legacy",
            "location": "https://github.com/login",
            "folderUuid": "folder-work",
            "faveIndex": 1,
            "openContents": ["tags": ["dev", "code"]],
            "secureContents": [
                "URLs": [
                    ["label": "website", "url": "https://github.com/login"],
                    ["label": "api", "url": "https://api.github.com"],
                ],
                "fields": [
                    ["designation": "username", "type": "T", "name": "login", "value": "octocat@example.invalid"],
                    ["designation": "password", "type": "P", "name": "password", "value": "synth-1pif-pass"],
                ],
                "notesPlain": "Migrated from 1Password 7",
                "sections": [[
                    "title": "Security",
                    "fields": [
                        ["k": "string", "n": "TOTP_1234", "t": "one-time password", "v": totpURI],
                        ["k": "concealed", "n": "recovery", "t": "Recovery Code", "v": "synth-rec-01"],
                    ],
                ]],
            ],
        ],
        [
            "uuid": "pass-1",
            "typeName": "passwords.Password",
            "title": "Router Admin",
            "location": "http://192.0.2.1",
            "secureContents": ["password": "synth-router-pass"],
        ],
        [
            "uuid": "card-1",
            "typeName": "wallet.financial.CreditCard",
            "title": "Corporate Visa",
            "folderUuid": "folder-work",
            "secureContents": [
                "cardholder": "Alex Example",
                "ccnum": "4111111111111111",
                "cvv": "123",
                "type": "visa",
                "expiry_mm": 8,
                "expiry_yy": 2029,
                "bank": "Example Bank",
            ],
        ],
        [
            "uuid": "ident-1",
            "typeName": "identities.Identity",
            "title": "Alex Identity",
            "secureContents": [
                "firstname": "Alex",
                "lastname": "Example",
                "email": "alex@example.invalid",
                "defphone": "+1-555-0100",
                "company": "Acme Corp",
                "address": [
                    "street": "123 Main St",
                    "city": "Metropolis",
                    "state": "CA",
                    "zip": "90210",
                    "country": "US",
                ],
            ],
        ],
        [
            "uuid": "passport-1",
            "typeName": "wallet.government.Passport",
            "title": "My Passport",
            "secureContents": [
                "fullname": "Alex Example",
                "number": "P1234567",
                "sections": [[
                    "title": "Details",
                    "fields": [
                        ["k": "string", "n": "issuing_country", "t": "Issuing Country", "v": "US"],
                    ],
                ]],
            ],
        ],
        [
            "uuid": "note-attach",
            "typeName": "securenotes.SecureNote",
            "title": "Tax Note",
            "attachments": [["filename": "receipt.pdf"]],
            "secureContents": ["notesPlain": "See attached receipt"],
        ],
        [
            "uuid": "trashed-1",
            "typeName": "webforms.WebForm",
            "title": "Deleted Login",
            "trashed": true,
            "secureContents": [:],
        ],
        [
            "uuid": "tomb-1",
            "typeName": "system.Tombstone",
        ],
        // Folder placed after items to verify two-pass resolution
        [
            "uuid": "folder-work",
            "typeName": "system.folder.Regular",
            "title": "Work",
        ],
    ]

    var lines = [String]()
    for rec in records {
        let jsonData = try JSONSerialization.data(withJSONObject: rec)
        lines.append(String(decoding: jsonData, as: UTF8.self))
        lines.append(delim)
    }
    lines.append("{malformed json")
    lines.append(delim)

    let payload = Data(lines.joined(separator: "\n").utf8)
    let plan = try VaultImporter.parse(data: payload, fileName: "data.1pif")

    #expect(plan.format == .onePassword1PIF)
    #expect(plan.folders == ["Work"])
    #expect(plan.loginCount == 2)
    #expect(plan.cardCount == 1)
    #expect(plan.identityCount == 1)
    #expect(plan.noteCount == 2)
    #expect(plan.totalCount == 6)
    // Warnings: attachment, trashed, tombstone, malformed
    #expect(plan.warnings.count == 4)

    let login = try #require(plan.items.first(where: { $0.name == "GitHub Legacy" }))
    #expect(login.favorite == true)
    #expect(login.folderName == "Work")
    #expect(login.username == "octocat@example.invalid")
    #expect(login.password == "synth-1pif-pass")
    #expect(login.totp == totpURI)
    #expect(login.uris.count == 2)
    #expect(login.tags == ["dev", "code"])
    #expect(login.customFields.contains(where: { $0.name == "Security: Recovery Code" && $0.hidden == true }))

    let card = try #require(plan.items.first(where: { $0.kind == .card }))
    #expect(card.cardFields["cardholderName"] == "Alex Example")
    #expect(card.cardFields["number"] == "4111111111111111")
    #expect(card.cardFields["expMonth"] == "8")
    #expect(card.cardFields["expYear"] == "2029")
    #expect(card.cardFields["code"] == "123")
    #expect(card.customFields.contains(where: { $0.name == "Bank" && $0.value == "Example Bank" }))

    let ident = try #require(plan.items.first(where: { $0.kind == .identity }))
    #expect(ident.identityFields["firstName"] == "Alex")
    #expect(ident.identityFields["address1"] == "123 Main St")
    #expect(ident.identityFields["city"] == "Metropolis")

    let passport = try #require(plan.items.first(where: { $0.name == "My Passport" }))
    #expect(passport.kind == .note)
    #expect(passport.tags.contains("1password/passport"))
    #expect(passport.customFields.contains(where: { $0.name == "Details: Issuing Country" && $0.value == "US" }))

    // 3. Directory bundle resolution: <dir>.1pif/data.1pif
    let bundleDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("claviger-1pif-bundle-\(UUID().uuidString).1pif", isDirectory: true)
    try FileManager.default.createDirectory(at: bundleDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: bundleDir) }
    try payload.write(to: bundleDir.appendingPathComponent("data.1pif"))

    let bundlePlan = try VaultImporter.parse(fileURL: bundleDir)
    #expect(bundlePlan.format == .onePassword1PIF)
    #expect(bundlePlan.totalCount == 6)
}
