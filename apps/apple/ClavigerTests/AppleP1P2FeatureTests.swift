@testable import ClavigerCore
import Darwin
import Foundation
import Testing

@Suite("Apple P1+P2 Suite & SSH Key Support")
struct AppleP1P2FeatureTests {

    @Test("Tags parser normalizes, deduplicates, merges, and OmniSearch #tag operator filters cleanly")
    func tagsAndOmniSearch() {
        let parsed = VaultTagParser.parse("#Dev, infra; #DEV, finance")
        #expect(parsed == ["Dev", "infra", "finance"])
        #expect(VaultTagParser.serialize(["#prod", "Prod", "ops"]) == "prod, ops")

        let baseFields = [
            EditableCustomField(name: "Region", value: "us-west-2", type: 0),
            EditableCustomField(name: "Tags", value: "legacy", type: 0),
        ]
        let merged = VaultTagParser.mergingTags(["infra", "prod"], into: baseFields)
        #expect(VaultTagParser.nonTagFields(from: merged).count == 1)
        #expect(VaultTagParser.extractTags(from: merged) == ["infra", "prod"])

        // Reprompt security invariant: reprompt items never expose tags in summary or OmniSearch.
        let hidden = ItemSummary(
            id: UUID(), name: "Protected Prod", kind: .login, favorite: false,
            folderID: nil, reprompt: true, collectionIDs: [], tags: ["secret-tag"]
        )
        #expect(hidden.tags.isEmpty)

        let taggedA = ItemSummary(
            id: UUID(), name: "GitHub Enterprise", kind: .login, favorite: true,
            folderID: nil, reprompt: false, collectionIDs: [], subtitle: "ops@example.invalid",
            tags: ["dev", "git"], vaultName: "Work"
        )
        let taggedB = ItemSummary(
            id: UUID(), name: "Personal Bank", kind: .login, favorite: false,
            folderID: nil, reprompt: false, collectionIDs: [], subtitle: "me@example.invalid",
            tags: ["finance"], vaultName: "Personal"
        )

        let engine = OmniSearchEngine()
        _ = engine.rebuild(summaries: [taggedA, taggedB, hidden])

        let tagHits = engine.search(OmniSearchRequest(query: "#dev"))
        #expect(tagHits.hits.map(\.uuid) == [taggedA.id])

        let vaultHits = engine.search(OmniSearchRequest(query: "vault:Personal"))
        #expect(vaultHits.hits.map(\.uuid) == [taggedB.id])
    }

    @Test("Watchtower Lite audits weak/reused/HTTP/expiring-card/2FA and HIBP k-anonymity sends only 5-char prefix")
    func watchtowerLiteAndHIBP() async throws {
        // Verify HIBP prefix/suffix FFI & range parser against known SHA-1 of "password"
        // SHA1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let hash = try #require(WatchtowerHIBP.prefixSuffix(for: "password"))
        #expect(hash.prefix == "5BAA6")
        #expect(hash.suffix == "1E4C9B93F3F0682250B6CF8331B7EE68FD8")
        #expect(WatchtowerHIBP.parseRangeResponse("00000000000000000000000000000000000:1\n\(hash.suffix):9545824\n", matchingSuffix: hash.suffix) == 9545824)
        #expect(WatchtowerHIBP.parseRangeResponse("00000000000000000000000000000000000:1\n", matchingSuffix: hash.suffix) == 0)

        // Create a real local .claviger vault with Watchtower test cases.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-wt-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let vaultURL = dir.appendingPathComponent("watchtower.claviger")
        let session = VaultSession(stateDirectory: dir.appendingPathComponent("state", isDirectory: true))
        _ = try await session.createLocalVault(at: vaultURL, password: "Master-Watchtower-Test-2026!", keyfileData: nil)

        let plan = try VaultImporter.parse(
            data: Data("""
            {
              "folders": [{"id": "f1", "name": "Ops"}],
              "items": [
                {
                  "type": 1, "name": "Legacy Portal", "folderId": "f1",
                  "login": {
                    "username": "alice", "password": "password",
                    "uris": [{"uri": "http://portal.example.invalid/login"}]
                  }
                },
                {
                  "type": 1, "name": "GitHub Main", "folderId": "f1",
                  "login": {
                    "username": "alice", "password": "password",
                    "uris": [{"uri": "https://github.com/login"}]
                  }
                },
                {
                  "type": 3, "name": "Old Corporate Card",
                  "card": {
                    "cardholderName": "Alex", "brand": "Visa", "number": "4111111111114242",
                    "expMonth": "01", "expYear": "2024", "code": "742"
                  }
                }
              ]
            }
            """.utf8),
            fileName: "wt.json",
            format: .bitwardenJSON,
            existingItems: []
        )
        _ = try await session.importPlan(plan, duplicateStrategy: .keepBoth)

        let report = try await session.healthReport()
        #expect(report.passwordsChecked == 2)
        #expect(report.reused.count == 2)
        #expect(report.weak.count == 2)
        #expect(report.insecureHTTP.count == 1)
        #expect(report.expiringCards.count == 1)
        #expect(report.expiringCards.first?.expired == true)
        #expect(report.twoFactorEligible.contains(where: { $0.domain == "github.com" }))
        #expect(report.score < 100)

        // Opt-in HIBP check must ONLY ever transmit 5-character prefixes.
        let requestedPrefixes = LockedPrefixRecorder()
        let breaches = try await session.checkWatchtowerBreaches { prefix in
            requestedPrefixes.record(prefix)
            if prefix == "5BAA6" {
                return "\(hash.suffix):42000\n"
            }
            return ""
        }
        #expect(requestedPrefixes.prefixes == ["5BAA6"])
        #expect(breaches.count == 2)
        #expect(breaches.first?.breachCount == 42000)
    }

    @Test("Biometric CLI UNIX socket server enforces 0600 permissions, grants tokens, and serves list/get/read/totp")
    func biometricCLISocketRoundtrip() async throws {
        let sockPath = "/tmp/clv-apple-bio-\(getpid())-\(UInt32.random(in: 1000...9999)).sock"
        defer { _ = unlink(sockPath) }

        let itemID = UUID()
        let delegate = MockBiometricCLIDelegate(itemID: itemID)
        let server = BiometricCLIAgentServer(socketPath: sockPath, grantTTL: 60)
        try server.start(delegate: delegate)
        defer { server.stop() }

        // Verify strict 0600 permissions on bound socket.
        var st = stat()
        #expect(lstat(sockPath, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)

        // 1. Unauthenticated request is rejected.
        let denied = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "0", "method": "cli_list", "params": ["grantToken": "bogus"]
        ])
        #expect(denied["ok"] as? Bool == false)

        // 2. Request biometric grant token.
        let grant = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "1", "method": "cli_session_grant", "params": [:]
        ])
        #expect(grant["ok"] as? Bool == true)
        let grantResult = try #require(grant["result"] as? [String: Any])
        let token = try #require(grantResult["grantToken"] as? String)
        #expect(token.count == 64)

        // 3. cli_list
        let list = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "2", "method": "cli_list", "params": ["grantToken": token]
        ])
        #expect(list["ok"] as? Bool == true)
        let listArr = try #require(list["result"] as? [[String: Any]])
        #expect(listArr.first?["name"] as? String == "GitHub")

        // 4. cli_get
        let got = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "3", "method": "cli_get",
            "params": ["grantToken": token, "query": "GitHub", "field": "username"]
        ])
        #expect(got["ok"] as? Bool == true)
        #expect(got["result"] as? String == "octocat")

        // 5. cli_read (claviger:// reference)
        let read = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "4", "method": "cli_read",
            "params": ["grantToken": token, "reference": "claviger://GitHub/password"]
        ])
        #expect(read["ok"] as? Bool == true)
        #expect(read["result"] as? String == "synth-cli-secret-99")

        // 6. cli_totp
        let totp = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "5", "method": "cli_totp",
            "params": ["grantToken": token, "itemId": itemID.uuidString]
        ])
        #expect(totp["ok"] as? Bool == true)
        let totpResult = try #require(totp["result"] as? [String: Any])
        #expect(totpResult["code"] as? String == "654321")

        // 7. Revoking grants immediately invalidates the token.
        server.revokeAllGrants()
        let revoked = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "6", "method": "cli_list", "params": ["grantToken": token]
        ])
        #expect(revoked["ok"] as? Bool == false)
    }

    @Test("Biometric CLI grant rejects issuance if vault locks during authorization")
    func cliSessionGrantRejectsLockDuringBiometricPrompt() throws {
        let sockPath = "/tmp/clv-apple-lockrace-\(getpid())-\(UInt32.random(in: 1000...9999)).sock"
        defer { _ = unlink(sockPath) }

        let server = BiometricCLIAgentServer(socketPath: sockPath)
        let delegate = LockRaceMockBiometricCLIDelegate()
        try server.start(delegate: delegate)
        defer { server.stop() }

        let grant = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "1", "method": "cli_session_grant", "params": [:]
        ])
        #expect(grant["ok"] as? Bool == false)
        let err = try #require(grant["error"] as? String)
        #expect(err.lowercased().contains("locked"))
    }

    @Test("Biometric CLI grant rejects issuance if revokeAllGrants races during authorization")
    func cliSessionGrantRejectsConcurrentRevokeDuringAuthorization() throws {
        let sockPath = "/tmp/clv-apple-revrace-\(getpid())-\(UInt32.random(in: 1000...9999)).sock"
        defer { _ = unlink(sockPath) }

        let server = BiometricCLIAgentServer(socketPath: sockPath)
        let delegate = RevokeRaceMockBiometricCLIDelegate(server: server)
        try server.start(delegate: delegate)
        defer { server.stop() }

        let grant = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "1", "method": "cli_session_grant", "params": [:]
        ])
        #expect(grant["ok"] as? Bool == false)
        let err = try #require(grant["error"] as? String)
        #expect(err.lowercased().contains("changed"))
    }

    @Test("Biometric CLI grant rejects issuance if server stops during authorization")
    func cliSessionGrantRejectsStopDuringAuthorization() throws {
        let sockPath = "/tmp/clv-apple-stoprace-\(getpid())-\(UInt32.random(in: 1000...9999)).sock"
        defer { _ = unlink(sockPath) }

        let server = BiometricCLIAgentServer(socketPath: sockPath)
        let delegate = StopRaceMockBiometricCLIDelegate(server: server)
        try server.start(delegate: delegate)
        defer { server.stop() }

        let grant = try sendFramedRPC(socketPath: sockPath, body: [
            "version": 1, "id": "1", "method": "cli_session_grant", "params": [:]
        ])
        #expect(grant["ok"] as? Bool == false)
        let err = try #require(grant["error"] as? String)
        #expect(err.lowercased().contains("changed"))
    }

    @Test("Conditional attachment receipt accepts SSH key ciphers (type 5)")
    func attachmentMutationReceiptAcceptsSSHKeyType5() throws {
        let cipherID = UUID()
        let payload = """
        {"id":"\(cipherID.uuidString.lowercased())","type":5,"edit":true,"viewPassword":true,"attachments":[]}
        """.data(using: .utf8)!
        let cipher = try JSONDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: payload)
        #expect(cipher.eligible)
    }

    @Test("Multi-Vault workspace merges All Vaults, scopes cleanly, and aggregates tags")
    func multiVaultWorkspaceScoping() {
        let primaryItem = ItemSummary(
            id: UUID(), name: "Vaultwarden Prod", kind: .login, favorite: false,
            folderID: nil, reprompt: false, collectionIDs: [], tags: ["work", "ops"]
        )
        let secondaryItem = ItemSummary(
            id: UUID(), name: "Home NAS", kind: .sshKey, favorite: true,
            folderID: nil, reprompt: false, collectionIDs: [], tags: ["home", "ops"]
        )
        let mountedDesc = MountedVaultDescriptor(
            name: "Personal", url: URL(fileURLWithPath: "/tmp/Personal.claviger"), itemCount: 1
        )

        let all = MultiVaultWorkspace.mergedItems(
            primaryName: "Vaultwarden",
            primaryItems: [primaryItem],
            mountedVaults: [(mountedDesc, [secondaryItem])],
            scope: .allVaults
        )
        #expect(all.count == 2)
        #expect(all.first(where: { $0.id == primaryItem.id })?.vaultName == "Vaultwarden")
        #expect(all.first(where: { $0.id == secondaryItem.id })?.vaultName == "Personal")

        let onlyMounted = MultiVaultWorkspace.mergedItems(
            primaryName: "Vaultwarden",
            primaryItems: [primaryItem],
            mountedVaults: [(mountedDesc, [secondaryItem])],
            scope: .mounted(mountedDesc.id)
        )
        #expect(onlyMounted.map(\.id) == [secondaryItem.id])

        let tags = MultiVaultWorkspace.allTags(in: all)
        #expect(tags.first?.tag == "ops" && tags.first?.count == 2)
    }

    @Test("Emergency Kit PDF renders valid %PDF- bytes with QR backup and writes with 0600 permissions")
    func emergencyKitPDFGeneration() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-kit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let pdfURL = dir.appendingPathComponent("Claviger-Emergency-Kit.pdf")
        let content = EmergencyKitContent(
            vaultName: "Personal.claviger",
            isLocalVault: true,
            vaultLocation: "/vaults/Personal.claviger",
            keyfileBackupHex: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        )
        let bytes = try EmergencyKitPDF.write(content, to: pdfURL)
        #expect(bytes.count > 1000)
        #expect(String(decoding: bytes.prefix(5), as: UTF8.self) == "%PDF-")

        var st = stat()
        #expect(lstat(pdfURL.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)
    }

    #if CLAVIGER_WRITE_BUILD
    @Test("SSH keygen/inspect FFI and real ItemKind.sshKey (type 5) create/edit round-trip on local .claviger vault")
    func sshKeygenAndVaultRoundtrip() async throws {
        let ed = try SSHKeySupport.generate(algorithm: .ed25519, comment: "bastion@example")
        #expect(ed.keyType == "ssh-ed25519")
        #expect(ed.publicKey.hasPrefix("ssh-ed25519 "))
        #expect(ed.keyFingerprint.hasPrefix("SHA256:"))

        let inspected = try SSHKeySupport.inspect(ed.privateKey)
        #expect(inspected.keyFingerprint == ed.keyFingerprint)
        #expect(inspected.publicKey.hasPrefix("ssh-ed25519 "))

        let ecdsa = try SSHKeySupport.generate(algorithm: .ecdsaP256, comment: "prod@example")
        #expect(ecdsa.publicKey.hasPrefix("ecdsa-sha2-nistp256 "))
        #expect(ecdsa.keyFingerprint.hasPrefix("SHA256:"))

        // Save as real ItemKind.sshKey (type 5) with Tags into a local .claviger vault and edit it.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-ssh-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let vaultURL = dir.appendingPathComponent("dev.claviger")
        let session = VaultSession(stateDirectory: dir.appendingPathComponent("state", isDirectory: true))
        _ = try await session.createLocalVault(at: vaultURL, password: "SSH-Roundtrip-Master-2026!", keyfileData: nil)

        let taggedFields = VaultTagParser.mergingTags(["ssh", "prod"], into: [])
        let created = try await session.createSSHKeyItem(
            name: "Prod Bastion",
            privateKey: ed.privateKey,
            publicKey: ed.publicKey,
            fingerprint: ed.keyFingerprint,
            notes: "# Bastion Access\n- Region: us-east",
            customFields: taggedFields
        )
        let savedItem = try #require(created.items.first(where: { $0.name == "Prod Bastion" }))
        #expect(savedItem.kind == .sshKey)
        #expect(savedItem.tags == ["ssh", "prod"])

        let draft = try await session.prepareItemEdit(item: savedItem.id, passwordProof: nil)
        #expect(draft.kind == .sshKey)
        #expect(draft.sshFields["keyFingerprint"] == ed.keyFingerprint)

        let updated = try await session.saveItemEdits(draft.id, changes: [
            .sshField("privateKey", ecdsa.privateKey),
            .sshField("publicKey", ecdsa.publicKey),
            .sshField("keyFingerprint", ecdsa.keyFingerprint),
        ])
        let updatedItem = try #require(updated.items.first(where: { $0.id == savedItem.id }))
        #expect(updatedItem.subtitle == ecdsa.keyFingerprint)
    }

    @Test("Protected SSH key creation validates proof pre-create, returns confirmed ID, and attaches with proof")
    func protectedSSHKeyCreateWithIDAndAttachment() async throws {
        let ed = try SSHKeySupport.generate(algorithm: .ed25519, comment: "protected@example")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-ssh-att-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let vaultURL = dir.appendingPathComponent("ssh-protected.claviger")
        let attachURL = dir.appendingPathComponent("cert.pub")
        try Data("ssh-cert-data".utf8).write(to: attachURL)

        let session = VaultSession(stateDirectory: dir.appendingPathComponent("state", isDirectory: true))
        let password = "SSH-Protected-Master-2026!"
        _ = try await session.createLocalVault(
            at: vaultURL,
            password: password,
            keyfileData: nil,
            kdf: LocalVaultKDF(type: 0, iterations: 5000)
        )

        // Wrong proof with requireProofIfProtected must fail before creating any SSH key item.
        await #expect(throws: PilotError.wrongPassword) {
            _ = try await session.createSSHKeyItemOutcome(
                name: "Should Not Exist",
                privateKey: ed.privateKey,
                publicKey: ed.publicKey,
                fingerprint: ed.keyFingerprint,
                reprompt: true,
                passwordProof: "wrong-password",
                requireProofIfProtected: true
            )
        }
        #expect(try await session.presentation().items.isEmpty)

        // Valid proof returns server-confirmed UUID and allows uploading attachments to reprompt item.
        let created = try await session.createSSHKeyItemOutcome(
            name: "Protected Bastion",
            privateKey: ed.privateKey,
            publicKey: ed.publicKey,
            fingerprint: ed.keyFingerprint,
            reprompt: true,
            passwordProof: password,
            requireProofIfProtected: true
        )
        #expect(created.syncError == nil)
        let confirmedID = try #require(created.createdID)
        let presentation = try #require(created.presentation)
        #expect(presentation.items.first(where: { $0.id == confirmedID })?.reprompt == true)

        await #expect(throws: PilotError.wrongPassword) {
            _ = try await session.changeAttachment(item: confirmedID, change: .upload(attachURL), passwordProof: "")
        }
        let uploaded = try await session.changeAttachment(item: confirmedID, change: .upload(attachURL), passwordProof: password)
        #expect(!uploaded.removed)
        let downloaded = try await session.downloadAttachment(item: confirmedID, attachment: uploaded.attachmentID, passwordProof: password)
        #expect(downloaded == Data("ssh-cert-data".utf8))
    }
    #endif
}

private final class LockedPrefixRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var values = [String]()

    func record(_ prefix: String) {
        lock.withLock { values.append(prefix) }
    }

    var prefixes: [String] {
        lock.withLock { values }
    }
}

private final class LockRaceMockBiometricCLIDelegate: BiometricCLIAgentDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var checks = 0

    func authorizeBiometricGrant(reason: String) async -> Bool { true }

    func isVaultUnlocked() async -> Bool {
        lock.withLock {
            checks += 1
            return checks == 1
        }
    }

    func listCLIItems() async -> Result<[BiometricCLIItemSummary], BiometricCLIError> { .failure(.locked) }
    func getCLIItem(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError> { .failure(.locked) }
    func totpForCLIItem(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError> { .failure(.locked) }
}

private final class RevokeRaceMockBiometricCLIDelegate: BiometricCLIAgentDelegate, @unchecked Sendable {
    private let server: BiometricCLIAgentServer

    init(server: BiometricCLIAgentServer) {
        self.server = server
    }

    func authorizeBiometricGrant(reason: String) async -> Bool {
        server.revokeAllGrants()
        return true
    }

    func isVaultUnlocked() async -> Bool { true }
    func listCLIItems() async -> Result<[BiometricCLIItemSummary], BiometricCLIError> { .failure(.locked) }
    func getCLIItem(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError> { .failure(.locked) }
    func totpForCLIItem(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError> { .failure(.locked) }
}

private final class StopRaceMockBiometricCLIDelegate: BiometricCLIAgentDelegate, @unchecked Sendable {
    private let server: BiometricCLIAgentServer

    init(server: BiometricCLIAgentServer) {
        self.server = server
    }

    func authorizeBiometricGrant(reason: String) async -> Bool {
        server.stop()
        return true
    }

    func isVaultUnlocked() async -> Bool { true }
    func listCLIItems() async -> Result<[BiometricCLIItemSummary], BiometricCLIError> { .failure(.locked) }
    func getCLIItem(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError> { .failure(.locked) }
    func totpForCLIItem(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError> { .failure(.locked) }
}

private final class MockBiometricCLIDelegate: BiometricCLIAgentDelegate, @unchecked Sendable {
    let itemID: UUID

    init(itemID: UUID) {
        self.itemID = itemID
    }

    func authorizeBiometricGrant(reason: String) async -> Bool { true }
    func isVaultUnlocked() async -> Bool { true }

    func listCLIItems() async -> Result<[BiometricCLIItemSummary], BiometricCLIError> {
        .success([
            BiometricCLIItemSummary(id: itemID.uuidString.lowercased(), name: "GitHub", type: "login", username: "octocat", favorite: true, tags: ["dev"])
        ])
    }

    func getCLIItem(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError> {
        guard query.caseInsensitiveCompare("GitHub") == .orderedSame else { return .failure(.notFound) }
        switch field?.lowercased() {
        case "username": return .success(.string("octocat"))
        case "password": return .success(.string("synth-cli-secret-99"))
        default: return .failure(.notFound)
        }
    }

    func totpForCLIItem(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError> {
        guard itemID == self.itemID else { return .failure(.notFound) }
        return .success(BiometricCLITOTPResult(code: "654321", period: 30))
    }
}

private func sendFramedRPC(socketPath: String, body: [String: Any]) throws -> [String: Any] {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    precondition(fd >= 0)
    defer { close(fd) }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(socketPath.utf8)
    withUnsafeMutableBytes(of: &addr.sun_path) { dst in
        for i in 0..<bytes.count { dst[i] = bytes[i] }
        dst[bytes.count] = 0
    }
    let connected = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    #expect(connected == 0)

    let payload = try JSONSerialization.data(withJSONObject: body)
    #expect(BiometricCLIAgentServer.writeFrame(fd: fd, payload: payload))
    let replyData = try #require(BiometricCLIAgentServer.readFrame(fd: fd))
    return try #require(try JSONSerialization.jsonObject(with: replyData) as? [String: Any])
}
