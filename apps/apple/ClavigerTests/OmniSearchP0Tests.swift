@testable import ClavigerCore
import Darwin
import Foundation
import Testing

private func decodeDecryptedItem(_ json: [String: Any]) throws -> DecryptedVault.Item {
    let data = try JSONSerialization.data(withJSONObject: json)
    return try JSONDecoder().decode(DecryptedVault.Item.self, from: data)
}

private final class SearchTestNativeMessagingDelegate: NativeMessagingVaultDelegate, @unchecked Sendable {
    private let lock = NSLock()
    var unlocked = true
    var items: [ItemSummary] = []

    func nativeMessagingStatus() async -> NativeMessagingStatus {
        lock.withLock {
            NativeMessagingStatus(unlocked: unlocked, phase: unlocked ? "open" : "locked")
        }
    }

    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch] {
        let (currentItems, isOpen) = lock.withLock { (items, unlocked) }
        guard isOpen else { return [] }
        return UniversalAutofillEngine.searchNativeMessagingMatches(
            in: currentItems,
            query: "",
            origin: originURL,
            tabTitle: nil,
            limit: 50
        ).filter { $0.score > 0 }
    }

    func nativeMessagingSearch(query: String, origin: URL?, tabTitle: String?, limit: Int) async -> [NativeMessagingMatch] {
        let (currentItems, isOpen) = lock.withLock { (items, unlocked) }
        guard isOpen else { return [] }
        return UniversalAutofillEngine.searchNativeMessagingMatches(
            in: currentItems,
            query: query,
            origin: origin,
            tabTitle: tabTitle,
            limit: limit
        )
    }

    func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
        .failure(.notFound)
    }

    func nativeMessagingSaveLogin(origin: URL, username: String, password: String, name: String?) async -> NativeMessagingSaveResult {
        NativeMessagingSaveResult(saved: false)
    }

    func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async {}
}

private func sendNDJSONOverSocket(path: String, request: NativeMessagingRequest) throws -> (Data, NativeMessagingResponse) {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    #expect(fd >= 0)
    defer { Darwin.close(fd) }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    path.withCString { cstr in
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let buf = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            strncpy(buf, cstr, maxLen - 1)
        }
    }
    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let connected = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.connect(fd, sockPtr, addrLen)
        }
    }
    #expect(connected == 0)

    var payload = try JSONEncoder().encode(request)
    payload.append(UInt8(ascii: "\n"))
    _ = payload.withUnsafeBytes { raw in
        Darwin.write(fd, raw.baseAddress!, raw.count)
    }

    var responseData = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = Darwin.read(fd, &buf, buf.count)
        if n <= 0 { break }
        responseData.append(contentsOf: buf[0..<n])
        if responseData.contains(UInt8(ascii: "\n")) { break }
    }
    let trimmed = Data(responseData.prefix { $0 != UInt8(ascii: "\n") })
    let decoded = try JSONDecoder().decode(NativeMessagingResponse.self, from: trimmed)
    return (trimmed, decoded)
}

@Suite("OmniSearch P0 — Multi-token, Field Coverage, Reprompt Safety, MV3 vault.search")
struct OmniSearchP0Tests {

    @Test("Multi-token AND matches across name, subtitle, multi-URI, notes, custom fields, folder, collections, attachments, passkeys")
    func multiTokenAndFullFieldCoverage() throws {
        let folderID = UUID()
        let colID = UUID()
        let itemID = UUID()

        let decrypted = try decodeDecryptedItem([
            "id": itemID.uuidString,
            "name": "AWS Console",
            "kind": "login",
            "favorite": false,
            "folderId": folderID.uuidString,
            "reprompt": false,
            "fields": [
                ["id": "username", "label": "Username", "value": "xiaolai-ops", "secret": false],
                ["id": "password", "label": "Password", "value": "SuperSecretPass!99", "secret": true],
                ["id": "notes", "label": "Notes", "value": "us-east-1 prod vpc bastion", "secret": false],
                ["id": "field-0", "label": "Environment", "value": "production-cluster", "secret": false, "fieldType": 0],
                ["id": "field-1", "label": "API Token", "value": "hidden-token-never-index", "secret": true, "fieldType": 1],
            ],
            "credentialURIs": [
                ["uri": "https://console.aws.amazon.com/ec2", "match": 0],
                ["uri": "https://sso.cloud-west.example/start", "match": 1],
                ["uri": "https://ignored-never.example/login", "match": 5],
            ],
            "collectionIds": [colID.uuidString],
            "attachments": [
                ["id": "att-1", "name": "prod-root-ca.pem", "encryptedSize": 1024],
            ],
            "fido2Credentials": [
                ["credentialId": "cred-1", "rpId": "aws.amazon.com", "userName": "xiaolai-passkey"],
            ],
        ])

        let summary = decrypted.summary(
            folderNames: [folderID: "Cloud Infra"],
            collectionNames: [colID: "SRE Team"]
        )

        // Multi-token AND across disparate fields
        #expect(ItemSummary.matching("aws prod", in: [summary]).map(\.id) == [itemID])
        #expect(ItemSummary.matching("aws xiaolai", in: [summary]).map(\.id) == [itemID])
        #expect(ItemSummary.matching("cloud-west bastion", in: [summary]).map(\.id) == [itemID])
        #expect(ItemSummary.matching("production-cluster cloud", in: [summary]).map(\.id) == [itemID])
        #expect(ItemSummary.matching("sre prod-root-ca", in: [summary]).map(\.id) == [itemID])
        #expect(ItemSummary.matching("aws xiaolai-passkey", in: [summary]).map(\.id) == [itemID])
        // Hidden custom field LABEL is searchable
        #expect(ItemSummary.matching("API Token", in: [summary]).map(\.id) == [itemID])

        // Multi-URI: secondary non-Never URI is indexed, Never (match == 5) URI is excluded
        #expect(summary.searchHosts.contains("console.aws.amazon.com"))
        #expect(summary.searchHosts.contains("sso.cloud-west.example"))
        #expect(!summary.searchHosts.contains("ignored-never.example"))
        #expect(ItemSummary.matching("ignored-never", in: [summary]).isEmpty)

        // Security invariant: raw password and hidden custom field VALUE are NEVER searchable
        #expect(ItemSummary.matching("SuperSecretPass", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("hidden-token-never-index", in: [summary]).isEmpty)

        // Missing second token fails AND
        #expect(ItemSummary.matching("aws nonexistent-token", in: [summary]).isEmpty)
    }

    @Test("Card truncation fix: brand, cardholderName, and last-4 remain searchable; full card number & CVV never indexed")
    func cardSearchCoverageAndSecretExclusion() throws {
        let cardID = UUID()
        let decrypted = try decodeDecryptedItem([
            "id": cardID.uuidString,
            "name": "Corporate Travel",
            "kind": "card",
            "favorite": false,
            "reprompt": false,
            "fields": [
                ["id": "brand", "label": "Brand", "value": "Visa", "secret": false],
                ["id": "cardholderName", "label": "Cardholder name", "value": "Jane Doe", "secret": false],
                ["id": "number", "label": "Card number", "value": "4111 5678 9012 4242", "secret": true],
                ["id": "code", "label": "Security code", "value": "987", "secret": true],
            ],
        ])

        let summary = decrypted.summary
        #expect(ItemSummary.matching("visa", in: [summary]).map(\.id) == [cardID])
        #expect(ItemSummary.matching("visa 4242", in: [summary]).map(\.id) == [cardID])
        #expect(ItemSummary.matching("jane doe", in: [summary]).map(\.id) == [cardID])
        #expect(ItemSummary.matching("corporate jane 4242", in: [summary]).map(\.id) == [cardID])

        // Full card number middle digits and CVV MUST NEVER be searchable
        #expect(ItemSummary.matching("5678", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("987", in: [summary]).isEmpty)
    }

    @Test("Identity truncation fix: firstName, lastName, company, phone, username, email all searchable; SSN/passport/license excluded")
    func identitySearchCoverageAndSecretExclusion() throws {
        let identityID = UUID()
        let decrypted = try decodeDecryptedItem([
            "id": identityID.uuidString,
            "name": "Primary Profile",
            "kind": "identity",
            "favorite": false,
            "reprompt": false,
            "fields": [
                ["id": "email", "label": "Email", "value": "ada@lovelace.dev", "secret": false],
                ["id": "firstName", "label": "First name", "value": "Ada", "secret": false],
                ["id": "lastName", "label": "Last name", "value": "Lovelace", "secret": false],
                ["id": "company", "label": "Company", "value": "Analytical Engines", "secret": false],
                ["id": "phone", "label": "Phone", "value": "+1-555-0199", "secret": false],
                ["id": "username", "label": "Username", "value": "adalovelace", "secret": false],
                ["id": "ssn", "label": "SSN", "value": "123-45-6789", "secret": true],
                ["id": "passportNumber", "label": "Passport", "value": "P99887766", "secret": true],
                ["id": "licenseNumber", "label": "License", "value": "DL-445566", "secret": true],
            ],
        ])

        let summary = decrypted.summary
        #expect(ItemSummary.matching("ada lovelace", in: [summary]).map(\.id) == [identityID])
        #expect(ItemSummary.matching("analytical 0199", in: [summary]).map(\.id) == [identityID])
        #expect(ItemSummary.matching("adalovelace lovelace.dev", in: [summary]).map(\.id) == [identityID])

        // Secret identity fields MUST NEVER be searchable
        #expect(ItemSummary.matching("123-45-6789", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("P99887766", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("DL-445566", in: [summary]).isEmpty)
    }

    @Test("Reprompt security invariant: reprompt items match ONLY name, kind.label, folderName, collectionNames")
    func repromptStrictRedaction() throws {
        let folderID = UUID()
        let colID = UUID()
        let itemID = UUID()
        let decrypted = try decodeDecryptedItem([
            "id": itemID.uuidString,
            "name": "Treasury Vault",
            "kind": "login",
            "favorite": false,
            "folderId": folderID.uuidString,
            "reprompt": true,
            "fields": [
                ["id": "username", "label": "Username", "value": "secret-cfo@corp.example", "secret": false],
                ["id": "password", "label": "Password", "value": "TopSecret!123", "secret": true],
                ["id": "notes", "label": "Notes", "value": "wire transfer routing 999", "secret": false],
                ["id": "field-0", "label": "Recovery Pin", "value": "alpha-beta", "secret": false, "fieldType": 0],
            ],
            "credentialURIs": [
                ["uri": "https://treasury.bank.example/auth", "match": 0],
            ],
            "collectionIds": [colID.uuidString],
            "attachments": [
                ["id": "att-1", "name": "secret-key.pdf", "encryptedSize": 512],
            ],
            "fido2Credentials": [
                ["credentialId": "cred-2", "rpId": "treasury.bank.example", "userName": "cfo-passkey"],
            ],
        ])

        let summary = decrypted.summary(
            folderNames: [folderID: "Finance"],
            collectionNames: [colID: "Executives"]
        )

        // Allowed fields MUST match
        #expect(ItemSummary.matching("Treasury", in: [summary]).map(\.id) == [itemID])
        #expect(ItemSummary.matching("Finance Treasury", in: [summary]).map(\.id) == [itemID])
        #expect(ItemSummary.matching("Executives Login", in: [summary]).map(\.id) == [itemID])

        // Protected fields MUST NEVER match or be exposed
        #expect(summary.subtitle == nil)
        #expect(summary.host == nil)
        #expect(summary.searchHosts.isEmpty)
        #expect(summary.searchMetadata.isEmpty)
        #expect(summary.searchNotes == nil)
        #expect(ItemSummary.matching("secret-cfo", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("treasury.bank.example", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("routing", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("Recovery Pin", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("alpha-beta", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("secret-key.pdf", in: [summary]).isEmpty)
        #expect(ItemSummary.matching("cfo-passkey", in: [summary]).isEmpty)
    }

    @Test("Relevance ranking orders exact title > prefix > host > substring > notes")
    func relevanceRankingOrder() {
        let noteHit = ItemSummary(id: UUID(), name: "Alpha Infra", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [], searchNotes: "Uses github mirror")
        let subHit = ItemSummary(id: UUID(), name: "My GitHub Backup", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [])
        let hostHit = ItemSummary(id: UUID(), name: "Code Portal", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [], host: "github.com")
        let prefixHit = ItemSummary(id: UUID(), name: "GitHub Enterprise", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [])
        let exactHit = ItemSummary(id: UUID(), name: "GitHub", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [])

        let ranked = ItemSummary.matching("github", in: [noteHit, subHit, hostHit, prefixHit, exactHit])
        #expect(ranked.map(\.id) == [exactHit.id, prefixHit.id, hostHit.id, subHit.id, noteHit.id])
    }

    @Test("NativeMessagingServer vault.search RPC searches unlocked vault, respects reprompt redaction, and returns zero secrets")
    func nativeMessagingVaultSearchRPC() throws {
        let sockURL = URL(fileURLWithPath: "/tmp/clv-s-\(UUID().uuidString.prefix(8)).sock")
        let sockPath = sockURL.path
        defer { try? FileManager.default.removeItem(at: sockURL) }

        let delegate = SearchTestNativeMessagingDelegate()
        let githubID = UUID()
        let awsID = UUID()
        let repromptID = UUID()
        let cardID = UUID()

        delegate.items = [
            ItemSummary(id: githubID, name: "GitHub", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [], subtitle: "xiaolai", host: "github.com", hasTOTP: true),
            ItemSummary(id: awsID, name: "AWS Console", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [], subtitle: "ops@co.example", host: "console.aws.amazon.com", searchNotes: "prod cluster"),
            ItemSummary(id: repromptID, name: "Swiss Bank", kind: .login, favorite: false, folderID: nil, reprompt: true, collectionIDs: [], subtitle: "hidden-user@bank.example", host: "secret.bank.example", folderName: "Banking"),
            ItemSummary(id: cardID, name: "Google Pay Visa", kind: .card, favorite: false, folderID: nil, reprompt: false, collectionIDs: [], subtitle: "Visa •••• 4242"),
        ]

        let server = NativeMessagingServer(socketURL: sockURL)
        try server.start(delegate: delegate)
        defer { server.stop() }

        // 1. Multi-token search without requiring a dot/hostname
        let (rawBytes, res) = try sendNDJSONOverSocket(
            path: sockPath,
            request: NativeMessagingRequest(type: "vault.search", requestId: "s-1", query: "aws prod", limit: 20, isJsonRpc: true)
        )
        #expect(res.ok == true)
        #expect(res.matches?.map(\.id) == [awsID])
        let rawString = String(data: rawBytes, encoding: .utf8) ?? ""
        #expect(!rawString.contains("password"))
        #expect(!rawString.contains("prod cluster"))

        // 2. Reprompt item cannot be probed by hidden username/host, and response redacts username & host
        let (_, repromptProbe) = try sendNDJSONOverSocket(
            path: sockPath,
            request: NativeMessagingRequest(type: "vault.search", requestId: "s-2", query: "hidden-user", limit: 20, isJsonRpc: true)
        )
        #expect(repromptProbe.matches?.isEmpty == true)

        let (_, repromptNameHit) = try sendNDJSONOverSocket(
            path: sockPath,
            request: NativeMessagingRequest(type: "vault.search", requestId: "s-3", query: "Swiss Banking", limit: 20, isJsonRpc: true)
        )
        #expect(repromptNameHit.matches?.count == 1)
        #expect(repromptNameHit.matches?.first?.id == repromptID)
        #expect(repromptNameHit.matches?.first?.username == nil)
        #expect(repromptNameHit.matches?.first?.host == nil)
        #expect(repromptNameHit.matches?.first?.reprompt == true)

        // 3. Locked vault returns empty matches
        delegate.unlocked = false
        let (_, lockedRes) = try sendNDJSONOverSocket(
            path: sockPath,
            request: NativeMessagingRequest(type: "vault.search", requestId: "s-4", query: "github", limit: 20, isJsonRpc: true)
        )
        #expect(lockedRes.ok == true)
        #expect(lockedRes.unlocked == false)
        #expect(lockedRes.matches?.isEmpty == true)
    }

    @Test("macOS responsiveness guards: VaultWindow preserves selection during typing, QuickAccessView memoizes ranking, ClavigerApp wires Cmd+K")
    func macOSResponsivenessGuards() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()

        let vaultWindow = try String(contentsOf: root.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)
        let searchChangeRange = try #require(vaultWindow.range(of: ".onChange(of: search)"))
        let searchChangeEnd = vaultWindow.index(searchChangeRange.upperBound, offsetBy: min(350, vaultWindow.distance(from: searchChangeRange.upperBound, to: vaultWindow.endIndex)))
        let searchChangeSnippet = String(vaultWindow[searchChangeRange.lowerBound..<searchChangeEnd])
        #expect(!searchChangeSnippet.contains("model.select(nil)"))

        let quickAccess = try String(contentsOf: root.appendingPathComponent("Claviger/QuickAccessView.swift"), encoding: .utf8)
        #expect(quickAccess.contains("@State private var cachedRanking"))
        #expect(quickAccess.contains("private func recomputeRanking()"))
        #expect(!quickAccess.contains("private var ranking: QuickAccessRankingResult"))

        let clavigerApp = try String(contentsOf: root.appendingPathComponent("Claviger/ClavigerApp.swift"), encoding: .utf8)
        #expect(clavigerApp.contains(".keyboardShortcut(\"f\")"))
        #expect(clavigerApp.contains(".keyboardShortcut(\"k\")"))
    }
}
