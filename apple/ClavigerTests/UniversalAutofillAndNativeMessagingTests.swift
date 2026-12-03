import ClavigerCore
import Darwin
import Foundation
import Testing

private func makeLoginItem(
    id: UUID = UUID(),
    name: String,
    username: String? = "alice@example.com",
    host: String? = nil,
    hasTOTP: Bool = false,
    reprompt: Bool = false
) -> ItemSummary {
    ItemSummary(
        id: id,
        name: name,
        kind: .login,
        favorite: false,
        folderID: nil,
        reprompt: reprompt,
        collectionIDs: [],
        subtitle: username,
        host: host,
        hasTOTP: hasTOTP
    )
}

private final class MockNativeMessagingDelegate: NativeMessagingVaultDelegate, @unchecked Sendable {
    private let lock = NSLock()
    var unlocked: Bool = true
    var items: [ItemSummary] = []
    var secrets: [UUID: (username: String, password: String, totp: String?)] = [:]
    var savedLogins: [(origin: URL, username: String, password: String, name: String?)] = []
    var updatedPasswords: [(id: UUID, password: String)] = []
    var lastActiveTab: NativeMessagingActiveTab?
    var lockCount = 0
    var unlockCount = 0
    var unlockRequests: [(method: String, secret: String?)] = []
    var lastCopyTotp: Bool?

    func nativeMessagingStatus() async -> NativeMessagingStatus {
        lock.withLock {
            NativeMessagingStatus(
                unlocked: unlocked,
                phase: unlocked ? "open" : "locked",
                isLocalVault: true,
                touchIDEnrolled: true,
                pinEnrolled: false,
                vaultLabel: "Personal",
                activeTab: lastActiveTab
            )
        }
    }

    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch] {
        let (currentItems, isOpen) = lock.withLock { (items, unlocked) }
        guard isOpen else { return [] }
        return currentItems.compactMap { item -> NativeMessagingMatch? in
            let score = UniversalAutofillEngine.matchScore(for: item, originURL: originURL)
            guard score > 0 else { return nil }
            return NativeMessagingMatch(
                id: item.id,
                name: item.name,
                username: item.subtitle,
                host: item.host,
                hasTOTP: item.hasTOTP,
                reprompt: item.reprompt,
                score: score
            )
        }
        .sorted { $0.score > $1.score }
    }

    func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
        lock.withLock {
            lastCopyTotp = copyTotp
            guard unlocked else { return .failure(.locked) }
            guard let item = items.first(where: { $0.id == id }) else { return .failure(.notFound) }
            if item.reprompt { return .failure(.repromptRequired) }
            guard let secret = secrets[id] else { return .failure(.notFound) }
            return .success(NativeMessagingFillPayload(
                itemId: id,
                username: secret.username,
                password: secret.password,
                totp: secret.totp,
                totpCopied: copyTotp && secret.totp != nil
            ))
        }
    }

    func nativeMessagingSaveLogin(
        origin: URL,
        username: String,
        password: String,
        name: String?
    ) async -> NativeMessagingSaveResult {
        lock.withLock {
            guard unlocked else { return NativeMessagingSaveResult(saved: false, error: "Vault is locked") }
            let newID = UUID()
            savedLogins.append((origin, username, password, name))
            items.append(makeLoginItem(id: newID, name: name ?? origin.host ?? "Saved", username: username, host: origin.host))
            secrets[newID] = (username, password, nil)
            return NativeMessagingSaveResult(saved: true, itemId: newID)
        }
    }

    func nativeMessagingUpdatePassword(
        id: UUID,
        password: String,
        origin: URL?
    ) async -> NativeMessagingSaveResult {
        lock.withLock {
            guard unlocked else { return NativeMessagingSaveResult(saved: false, itemId: id, error: "Vault is locked") }
            guard let existing = secrets[id] else {
                return NativeMessagingSaveResult(saved: false, itemId: id, error: "Item not found")
            }
            secrets[id] = (existing.username, password, existing.totp)
            updatedPasswords.append((id, password))
            return NativeMessagingSaveResult(saved: true, itemId: id)
        }
    }

    func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async {
        lock.withLock {
            lastActiveTab = tab
        }
    }

    func nativeMessagingRequestUnlock(method: String, secret: String?) async -> Bool {
        lock.withLock {
            unlockCount += 1
            unlockRequests.append((method, secret))
            if method == "pin" || method == "password" {
                guard let secret, !secret.isEmpty else { return false }
            }
            unlocked = true
            return true
        }
    }

    func nativeMessagingRequestLock() async {
        lock.withLock {
            lockCount += 1
            unlocked = false
        }
    }
}

private func connectUnixSocket(path: String) throws -> Int32 {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    precondition(fd >= 0)
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
        rawBuf.initializeMemory(as: UInt8.self, repeating: 0)
        for (i, byte) in bytes.enumerated() { rawBuf[i] = byte }
    }
    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    if rc != 0 {
        Darwin.close(fd)
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    return fd
}

private func sendNDJSON(_ json: [String: Any], fd: Int32) throws -> Data {
    var payload = try JSONSerialization.data(withJSONObject: json)
    payload.append(UInt8(ascii: "\n"))
    _ = payload.withUnsafeBytes { buf in
        Darwin.write(fd, buf.baseAddress!, payload.count)
    }
    return readLine(from: fd)
}

private func readLine(from fd: Int32) -> Data {
    var line = Data()
    var byte: UInt8 = 0
    while true {
        let n = Darwin.read(fd, &byte, 1)
        if n <= 0 { break }
        if byte == UInt8(ascii: "\n") { break }
        line.append(byte)
    }
    return line
}

private func sendLengthPrefixed(_ json: [String: Any], fd: Int32) throws -> Data {
    let payload = try JSONSerialization.data(withJSONObject: json)
    var len = UInt32(payload.count).littleEndian
    var frame = Data()
    withUnsafeBytes(of: &len) { frame.append(contentsOf: $0) }
    frame.append(payload)
    _ = frame.withUnsafeBytes { buf in
        Darwin.write(fd, buf.baseAddress!, frame.count)
    }

    var header = [UInt8](repeating: 0, count: 4)
    var readHeader = 0
    while readHeader < 4 {
        let n = Darwin.read(fd, &header[readHeader], 4 - readHeader)
        if n <= 0 { break }
        readHeader += n
    }
    let respLen = header.enumerated().reduce(UInt32(0)) { acc, pair in
        acc | (UInt32(pair.element) << (pair.offset * 8))
    }
    var body = [UInt8](repeating: 0, count: Int(respLen))
    var readBody = 0
    while readBody < Int(respLen) {
        let n = Darwin.read(fd, &body[readBody], Int(respLen) - readBody)
        if n <= 0 { break }
        readBody += n
    }
    return Data(body)
}

// MARK: - 1. Bundle-ID & app:// URI Matching Tests

@Test func bundleIDAndAppURIMatchingWorksForDesktopApps() {
    let slackItem = makeLoginItem(name: "Work Workspace", host: "slack.com")
    let customAppItem = makeLoginItem(name: "Internal VPN", host: "app://com.acme.vpnclient")
    let unrelated = makeLoginItem(name: "Bank", host: "bank.example.com")

    let slackContext = AutofillContext(appName: "Slack", bundleID: "com.tinyspeck.slackmacgap")
    #expect(UniversalAutofillEngine.matchScore(for: slackItem, context: slackContext) >= 240)
    #expect(UniversalAutofillEngine.matchScore(for: unrelated, context: slackContext) == 0)

    let customContext = AutofillContext(appName: "Acme VPN", bundleID: "com.acme.vpnclient")
    #expect(UniversalAutofillEngine.matchScore(for: customAppItem, context: customContext) == 280)
    #expect(UniversalAutofillEngine.matchScore(for: unrelated, context: customContext) == 0)

    // eTLD+1 registrable domain edge cases
    #expect(UniversalAutofillEngine.registrableDomain(for: "accounts.google.com") == "google.com")
    #expect(UniversalAutofillEngine.registrableDomain(for: "login.bbc.co.uk") == "bbc.co.uk")
    #expect(UniversalAutofillEngine.registrableDomain(for: "alice.github.io") == "alice.github.io")
    #expect(UniversalAutofillEngine.registrableDomain(for: "bob.github.io") != UniversalAutofillEngine.registrableDomain(for: "alice.github.io"))
}

// MARK: - 2. Zero-Extension Browser URL Reader Extraction & Domain Matching Tests

@Test func zeroExtensionBrowserURLReaderExtractsAndNormalizesURLs() {
    // Bare hostname in Safari/Chrome address bar (no scheme!)
    let bareCandidates = [
        AXBrowserURLCandidate(
            source: .addressBar,
            rawValue: "github.com/login",
            role: "AXTextField",
            description: "Address and search bar",
            identifier: "WEB_BROWSER_ADDRESS_AND_SEARCH_FIELD"
        ),
    ]
    let bareURL = UniversalAutofillEngine.extractBrowserURL(from: bareCandidates)
    #expect(bareURL?.absoluteString == "https://github.com/login")
    #expect(bareURL?.host == "github.com")

    // Priority: AXWebArea AXURL overrides address bar text (e.g., user typed partial text in omnibox)
    let priorityCandidates = [
        AXBrowserURLCandidate(
            source: .addressBar,
            rawValue: "search query with spaces",
            role: "AXTextField",
            description: "Address and search bar"
        ),
        AXBrowserURLCandidate(
            source: .windowDocument,
            rawValue: "https://mail.google.com/mail/u/0/"
        ),
        AXBrowserURLCandidate(
            source: .webAreaURL,
            rawValue: "https://accounts.google.com/v3/signin"
        ),
    ]
    let resolved = UniversalAutofillEngine.extractBrowserURL(from: priorityCandidates)
    #expect(resolved?.host == "accounts.google.com")

    // Rejects non-web schemes and non-address-bar inputs
    let rejectedCandidates = [
        AXBrowserURLCandidate(source: .windowDocument, rawValue: "chrome://settings/passwords"),
        AXBrowserURLCandidate(source: .addressBar, rawValue: "about:blank", role: "AXTextField", description: "URL"),
        AXBrowserURLCandidate(
            source: .addressBar,
            rawValue: "https://evil.example.com",
            role: "AXTextField",
            description: "Username field",
            identifier: "login_username"
        ),
    ]
    #expect(UniversalAutofillEngine.extractBrowserURL(from: rejectedCandidates) == nil)

    // Zero-extension context pins matching site logins at top of Quick Access without any extension!
    let githubLogin = makeLoginItem(name: "GitHub Personal", host: "github.com")
    let googleLogin = makeLoginItem(name: "Google Workspace", host: "google.com")
    let chromeSync = makeLoginItem(name: "Chrome Sync Note", host: "chrome.example.com")
    let zeroExtContext = AutofillContext(
        appName: "Google Chrome",
        bundleID: "com.google.Chrome",
        activeTabURL: bareURL,
        urlSource: .accessibilityReader
    )
    let ranked = UniversalAutofillEngine.rankForQuickAccess(
        items: [chromeSync, googleLogin, githubLogin],
        query: "",
        context: zeroExtContext
    )
    #expect(ranked.pinnedCount == 1)
    #expect(ranked.items.first?.id == githubLogin.id)
}

// MARK: - 3. Active-Tab URL Ranking in Quick Access Tests

@Test func activeTabURLPinsExactAndSubdomainLoginsAtTopOfQuickAccess() {
    let unrelated = makeLoginItem(name: "AWS Console", host: "console.aws.amazon.com")
    let baseDomain = makeLoginItem(name: "Google Main", host: "google.com")
    let exactHost = makeLoginItem(name: "Google Accounts", host: "accounts.google.com")

    let context = AutofillContext(
        appName: "Google Chrome",
        bundleID: "com.google.Chrome",
        activeTabURL: URL(string: "https://accounts.google.com/ServiceLogin"),
        activeTabTitle: "Sign in - Google Accounts",
        urlSource: .extensionIPC
    )

    let result = UniversalAutofillEngine.rankForQuickAccess(
        items: [unrelated, baseDomain, exactHost],
        query: "",
        context: context
    )
    #expect(result.pinnedCount == 2)
    #expect(result.items.map(\.id) == [exactHost.id, baseDomain.id, unrelated.id])
}

// MARK: - 4. UNIX Socket Peer-UID & Full JSON Protocol Round-Trip Tests

@Test func unixSocketServerVerifiesPeerUIDAndSpeaksFullJSONProtocol() async throws {
    let tmpDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("claviger-nm-test-\(UUID().uuidString.prefix(8))", isDirectory: true)
    let sockURL = tmpDir.appendingPathComponent("nm.sock")
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let delegate = MockNativeMessagingDelegate()
    let githubID = UUID()
    let repromptID = UUID()
    delegate.items = [
        makeLoginItem(id: githubID, name: "GitHub", username: "octocat", host: "github.com", hasTOTP: true),
        makeLoginItem(id: repromptID, name: "GitHub Admin", username: "admin", host: "github.com", reprompt: true),
        makeLoginItem(name: "Stripe", username: "billing@acme.com", host: "stripe.com"),
    ]
    delegate.secrets[githubID] = ("octocat", "s3cr3t-pass", "123456")
    delegate.secrets[repromptID] = ("admin", "top-secret", nil)

    let server = NativeMessagingServer(socketURL: sockURL)
    try server.start(delegate: delegate)
    defer { server.stop() }

    // Verify 0600 socket permissions
    let attrs = try FileManager.default.attributesOfItem(atPath: sockURL.path)
    let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
    #expect(perms == 0o600)

    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601

    // 1. Connect via NDJSON & verify LOCAL_PEERCRED UID verification
    let clientFD = try connectUnixSocket(path: sockURL.path)
    defer { Darwin.close(clientFD) }
    #expect(NativeMessagingServer.verifyPeerUID(fd: clientFD, expectedUID: getuid()) == true)
    #expect(NativeMessagingServer.verifyPeerUID(fd: clientFD, expectedUID: getuid() &+ 1) == false)

    // 2. status
    let statusData = try sendNDJSON(["type": "status", "requestId": "req-1"], fd: clientFD)
    let statusResp = try decoder.decode(NativeMessagingResponse.self, from: statusData)
    #expect(statusResp.ok == true)
    #expect(statusResp.requestId == "req-1")
    #expect(statusResp.unlocked == true)
    #expect(statusResp.phase == "open")
    #expect(statusResp.touchIDEnrolled == true)

    // 3. active_tab_update
    let tabData = try sendNDJSON([
        "type": "active_tab_update",
        "requestId": "req-2",
        "url": "https://github.com/login",
        "title": "Sign in to GitHub",
    ], fd: clientFD)
    let tabResp = try decoder.decode(NativeMessagingResponse.self, from: tabData)
    #expect(tabResp.ok == true)
    #expect(tabResp.acknowledged == true)
    #expect(server.currentActiveTab?.url == "https://github.com/login")
    #expect(delegate.lastActiveTab?.title == "Sign in to GitHub")

    // 4. get_matches(origin)
    let matchesData = try sendNDJSON([
        "type": "get_matches",
        "requestId": "req-3",
        "origin": "https://github.com",
    ], fd: clientFD)
    let matchesResp = try decoder.decode(NativeMessagingResponse.self, from: matchesData)
    #expect(matchesResp.ok == true)
    #expect(matchesResp.matches?.count == 2)
    #expect(matchesResp.matches?.contains(where: { $0.id == githubID }) == true)

    // 5. fill_item(id) — succeeds for regular login, rejects reprompt login
    let fillData = try sendNDJSON([
        "type": "fill_item",
        "requestId": "req-4",
        "id": githubID.uuidString,
    ], fd: clientFD)
    let fillResp = try decoder.decode(NativeMessagingResponse.self, from: fillData)
    #expect(fillResp.ok == true)
    #expect(fillResp.username == "octocat")
    #expect(fillResp.password == "s3cr3t-pass")
    #expect(fillResp.totp == "123456")

    let repromptData = try sendNDJSON([
        "type": "fill_item",
        "requestId": "req-5",
        "id": repromptID.uuidString,
    ], fd: clientFD)
    let repromptResp = try decoder.decode(NativeMessagingResponse.self, from: repromptData)
    #expect(repromptResp.ok == false)

    // 6. save_login over 4-byte length-prefixed Chrome Native Messaging framing
    let lpFD = try connectUnixSocket(path: sockURL.path)
    defer { Darwin.close(lpFD) }
    let saveData = try sendLengthPrefixed([
        "type": "save_login",
        "requestId": "req-6",
        "origin": "https://linear.app/login",
        "username": "builder@linear.app",
        "password": "generated-strong-password-123!",
        "name": "Linear",
    ], fd: lpFD)
    let saveResp = try decoder.decode(NativeMessagingResponse.self, from: saveData)
    #expect(saveResp.ok == true)
    #expect(saveResp.saved == true)
    #expect(saveResp.itemId != nil)
    #expect(delegate.savedLogins.count == 1)

    // 7. Broadcast vault.stateChanged event (e.g. Touch ID unlock/lock mirrored to Chrome)
    server.broadcastStatus(NativeMessagingStatus(unlocked: false, phase: "locked", touchIDEnrolled: true, vaultLabel: "Personal"))
    let pushLine = readLine(from: clientFD)
    let pushEvent = try decoder.decode(NativeMessagingEvent.self, from: pushLine)
    #expect(pushEvent.type == "event")
    #expect(pushEvent.event == "vault.stateChanged")
    #expect(pushEvent.unlocked == false)
    #expect(pushEvent.phase == "locked")
    #expect(pushEvent.vaultLabel == "Personal")
}

// MARK: - 5. Browser-Native JSON-RPC Wire Contract Test

@Test func browserNativeJsonRpcWireContractMatchesNativeMessagingServer() async throws {
    let tmpDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("claviger-nm-rpc-\(UUID().uuidString.prefix(8))", isDirectory: true)
    let sockURL = tmpDir.appendingPathComponent("nm.sock")
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let delegate = MockNativeMessagingDelegate()
    let githubID = UUID()
    delegate.items = [
        makeLoginItem(id: githubID, name: "GitHub", username: "octocat", host: "github.com", hasTOTP: true),
    ]
    delegate.secrets[githubID] = ("octocat", "old-pass-123", "654321")

    let server = NativeMessagingServer(socketURL: sockURL)
    try server.start(delegate: delegate)
    defer { server.stop() }

    let fd = try connectUnixSocket(path: sockURL.path)
    defer { Darwin.close(fd) }

    func rpc(_ id: String, _ method: String, _ params: [String: Any]) throws -> [String: Any] {
        let raw = try sendLengthPrefixed(["id": id, "method": method, "params": params], fd: fd)
        let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any]
        return obj ?? [:]
    }

    // 1. vault.status
    let statusMsg = try rpc("req_1", "vault.status", [:])
    #expect(statusMsg["id"] as? String == "req_1")
    #expect(statusMsg["error"] == nil)
    let statusRes = statusMsg["result"] as? [String: Any]
    #expect(statusRes?["phase"] as? String == "open")
    #expect(statusRes?["touchIDEnrolled"] as? Bool == true)

    // 2. vault.queryOrigin
    let queryMsg = try rpc("req_2", "vault.queryOrigin", ["origin": "https://github.com", "url": "https://github.com/login"])
    #expect(queryMsg["id"] as? String == "req_2")
    let queryRes = queryMsg["result"] as? [String: Any]
    let items = queryRes?["items"] as? [[String: Any]]
    #expect(items?.count == 1)
    #expect(items?.first?["id"] as? String == githubID.uuidString)
    #expect(items?.first?["hasTOTP"] as? Bool == true)

    // 3. vault.resolveFill (fill + copyPassword + copyTOTP)
    let fillMsg = try rpc("req_3", "vault.resolveFill", [
        "itemId": githubID.uuidString,
        "origin": "https://github.com",
        "userAction": "fill",
    ])
    let fillRes = fillMsg["result"] as? [String: Any]
    #expect(fillRes?["username"] as? String == "octocat")
    #expect(fillRes?["password"] as? String == "old-pass-123")
    #expect(fillRes?["totp"] as? String == "654321")
    #expect(fillRes?["totpCopied"] as? Bool == true)

    let copyTotpMsg = try rpc("req_4", "vault.resolveFill", [
        "itemId": githubID.uuidString,
        "origin": "https://github.com",
        "userAction": "copyTOTP",
    ])
    let copyTotpRes = copyTotpMsg["result"] as? [String: Any]
    #expect(copyTotpRes?["value"] as? String == "654321")
    #expect(copyTotpRes?["password"] == nil)

    // 4. vault.totp
    let totpMsg = try rpc("req_5", "vault.totp", ["itemId": githubID.uuidString, "origin": "https://github.com"])
    let totpRes = totpMsg["result"] as? [String: Any]
    #expect(totpRes?["code"] as? String == "654321")
    #expect(totpRes?["totp"] as? String == "654321")

    // 5. vault.generatePassword
    let genMsg = try rpc("req_6", "vault.generatePassword", ["mode": "password"])
    let genRes = genMsg["result"] as? [String: Any]
    let generated = genRes?["password"] as? String ?? ""
    #expect(generated.count == 20)

    // 6. vault.saveLogin
    let saveMsg = try rpc("req_7", "vault.saveLogin", [
        "origin": "https://linear.app",
        "url": "https://linear.app/login",
        "username": "dev@linear.app",
        "password": "fresh-password-999!",
    ])
    let saveRes = saveMsg["result"] as? [String: Any]
    #expect(saveRes?["saved"] as? Bool == true)
    #expect(saveRes?["itemId"] as? String != nil)

    // 7. vault.updatePassword
    let updateMsg = try rpc("req_8", "vault.updatePassword", [
        "itemId": githubID.uuidString,
        "origin": "https://github.com",
        "password": "rotated-password-456!",
    ])
    let updateRes = updateMsg["result"] as? [String: Any]
    #expect(updateRes?["saved"] as? Bool == true)
    #expect(updateRes?["updated"] as? Bool == true)
    #expect(delegate.updatedPasswords.count == 1)
    #expect(delegate.updatedPasswords.first?.password == "rotated-password-456!")

    // 8. quickAccess.activeTabChanged
    let tabMsg = try rpc("req_9", "quickAccess.activeTabChanged", [
        "tabId": 7,
        "origin": "https://github.com",
        "title": "GitHub",
    ])
    let tabRes = tabMsg["result"] as? [String: Any]
    #expect(tabRes?["acknowledged"] as? Bool == true)
    #expect(delegate.lastActiveTab?.origin == "https://github.com")

    // 9. vault.lock & vault.unlock
    let lockMsg = try rpc("req_10", "vault.lock", [:])
    let lockRes = lockMsg["result"] as? [String: Any]
    #expect(lockRes?["phase"] as? String == "locked")
    #expect(delegate.lockCount == 1)

    let unlockMsg = try rpc("req_11", "vault.unlock", ["method": "touchID"])
    let unlockRes = unlockMsg["result"] as? [String: Any]
    #expect(unlockRes?["phase"] as? String == "open")
    #expect(unlockRes?["unlocked"] as? Bool == true)
    #expect(delegate.unlockCount == 1)
}

@Test func nativeMessagingRoutesPinAndPasswordUnlockAndSkipsTotpCopyOnCopyActions() async throws {
    let tmpDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("claviger-nm-pin-\(UUID().uuidString.prefix(8))", isDirectory: true)
    let sockURL = tmpDir.appendingPathComponent("nm.sock")
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let delegate = MockNativeMessagingDelegate()
    delegate.unlocked = false
    let itemID = UUID()
    delegate.items = [
        makeLoginItem(id: itemID, name: "GitHub", username: "octocat", host: "github.com", hasTOTP: true),
    ]
    delegate.secrets[itemID] = ("octocat", "s3cr3t", "123456")

    let server = NativeMessagingServer(socketURL: sockURL)
    try server.start(delegate: delegate)
    defer { server.stop() }

    let fd = try connectUnixSocket(path: sockURL.path)
    defer { Darwin.close(fd) }

    func rpc(_ id: String, _ method: String, _ params: [String: Any]) throws -> [String: Any] {
        let raw = try sendLengthPrefixed(["id": id, "method": method, "params": params], fd: fd)
        return (try JSONSerialization.jsonObject(with: raw) as? [String: Any]) ?? [:]
    }

    // 1. PIN unlock routes cleanly with secret preserved
    let pinMsg = try rpc("u1", "vault.unlock", ["method": "pin", "password": "246810"])
    #expect((pinMsg["result"] as? [String: Any])?["unlocked"] as? Bool == true)
    #expect(delegate.unlockRequests.last?.method == "pin")
    #expect(delegate.unlockRequests.last?.secret == "246810")

    // 2. Lock and unlock with master password
    _ = try rpc("u2", "vault.lock", [:])
    let pwdMsg = try rpc("u3", "vault.unlock", ["method": "password", "password": "correct-horse-battery"])
    #expect((pwdMsg["result"] as? [String: Any])?["unlocked"] as? Bool == true)
    #expect(delegate.unlockRequests.last?.method == "password")
    #expect(delegate.unlockRequests.last?.secret == "correct-horse-battery")

    // 3. copyUsername and copyPassword must NOT copy TOTP to clipboard
    let copyUserMsg = try rpc("c1", "vault.resolveFill", [
        "itemId": itemID.uuidString,
        "origin": "https://github.com",
        "userAction": "copyUsername",
    ])
    let copyUserRes = copyUserMsg["result"] as? [String: Any]
    #expect(copyUserRes?["value"] as? String == "octocat")
    #expect(copyUserRes?["totpCopied"] as? Bool == false)
    #expect(delegate.lastCopyTotp == false)

    let copyPwdMsg = try rpc("c2", "vault.resolveFill", [
        "itemId": itemID.uuidString,
        "origin": "https://github.com",
        "userAction": "copyPassword",
    ])
    let copyPwdRes = copyPwdMsg["result"] as? [String: Any]
    #expect(copyPwdRes?["value"] as? String == "s3cr3t")
    #expect(copyPwdRes?["totpCopied"] as? Bool == false)
    #expect(delegate.lastCopyTotp == false)
}

@Test("UniversalAutofillEngine isolates multi-label public suffix cross-tenant hosts")
func universalAutofillPublicSuffixCrossTenantIsolation() throws {
    let crossTenantPairs: [(String, String)] = [
        ("a.web.app", "b.web.app"),
        ("a.workers.dev", "b.workers.dev"),
        ("a.me.ke", "b.me.ke"),
        ("a.k12.ca.us", "b.k12.ca.us"),
        ("a.lib.ca.us", "b.lib.ca.us"),
        ("a.s3.amazonaws.com", "b.s3.amazonaws.com"),
        ("a.com.ng", "b.com.ng"),
    ]

    for (storedHost, activeHost) in crossTenantPairs {
        let item = ItemSummary(
            id: UUID(),
            name: "Tenant Account",
            kind: .login,
            favorite: false,
            folderID: nil,
            reprompt: false,
            collectionIDs: [],
            subtitle: "user@example.com",
            host: storedHost,
            hasTOTP: false
        )
        let activeURL = try #require(URL(string: "https://\(activeHost)/login"))
        #expect(UniversalAutofillEngine.strictOriginMatchScore(for: item, originURL: activeURL) == 0)
        #expect(UniversalAutofillEngine.matchScore(for: item, originURL: activeURL) == 0)
    }
}

@Test("UniversalAutofillEngine isolates regional AWS S3 and amazonaws.com endpoints (P1-7)")
func universalAutofillRegionalAWSS3Isolation() throws {
    let crossBucketPairs: [(String, String)] = [
        ("a.s3.us-east-1.amazonaws.com", "b.s3.us-east-1.amazonaws.com"),
        ("a.s3.dualstack.us-east-1.amazonaws.com", "b.s3.dualstack.us-east-1.amazonaws.com"),
        ("a.s3-website.us-west-2.amazonaws.com", "b.s3-website.us-west-2.amazonaws.com"),
        ("a.s3-us-west-2.amazonaws.com", "b.s3-us-west-2.amazonaws.com"),
        ("a.execute-api.amazonaws.com", "b.execute-api.amazonaws.com"),
        ("api1.execute-api.us-east-1.amazonaws.com", "api2.execute-api.us-east-1.amazonaws.com"),
    ]

    for (storedHost, activeHost) in crossBucketPairs {
        let item = makeLoginItem(name: "Bucket Account", host: storedHost)
        let activeURL = try #require(URL(string: "https://\(activeHost)/login"))
        #expect(UniversalAutofillEngine.strictOriginMatchScore(for: item, originURL: activeURL) == 0)
        #expect(UniversalAutofillEngine.matchScore(for: item, originURL: activeURL) == 0)
    }

    // Any *.amazonaws.com host requires exact host match (empty registrable domain)
    #expect(UniversalAutofillEngine.registrableDomain(for: "s3.us-east-1.amazonaws.com") == "")
    #expect(UniversalAutofillEngine.registrableDomain(for: "a.s3.dualstack.us-east-1.amazonaws.com") == "")
    #expect(UniversalAutofillEngine.registrableDomain(for: "api1.execute-api.us-east-1.amazonaws.com") == "")
    #expect(UniversalAutofillEngine.registrableDomain(for: "s3-website.us-west-2.amazonaws.com") == "")
    #expect(UniversalAutofillEngine.registrableDomain(for: "us-east-1.amazonaws.com") == "")

    // Exact same host still scores 300
    let sameBucket = makeLoginItem(name: "Bucket A", host: "a.s3.dualstack.us-east-1.amazonaws.com")
    let sameBucketURL = try #require(URL(string: "https://a.s3.dualstack.us-east-1.amazonaws.com/"))
    #expect(UniversalAutofillEngine.strictOriginMatchScore(for: sameBucket, originURL: sameBucketURL) == 300)
}
