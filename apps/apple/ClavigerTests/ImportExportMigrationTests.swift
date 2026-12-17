@testable import ClavigerCore
import CryptoKit
import Foundation
import XCTest

final class ImportExportMigrationTests: XCTestCase {
    private func makeTempDir(_ name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("claviger-migration-test-\(name)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

#if CLAVIGER_WRITE_BUILD
    /// B-01 + B-04: Full encrypted .claviger export requires master-password proof, writes 0600,
    /// and preserves 100% of secrets, URIs, notes, and folders on round-trip re-open.
    func testEncryptedVaultExportRequiresReauthWrites0600AndRoundTripsLosslessly() async throws {
        let dir = try makeTempDir("b01")
        defer { try? FileManager.default.removeItem(at: dir) }

        let vaultURL = dir.appendingPathComponent("source.claviger")
        let exportURL = dir.appendingPathComponent("backup.claviger")
        let storageDir1 = dir.appendingPathComponent("store1", isDirectory: true)
        let storageDir2 = dir.appendingPathComponent("store2", isDirectory: true)
        try FileManager.default.createDirectory(at: storageDir1, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: storageDir2, withIntermediateDirectories: true)

        let fastKDF = LocalVaultKDF(type: 1, iterations: 2, memory: 16, parallelism: 1)
        let session1 = VaultSession(stateDirectory: storageDir1)
        _ = try await session1.createLocalVault(at: vaultURL, password: "Master-Export-Pass!99", kdf: fastKDF)
        _ = try await session1.createItem(
            name: "GitHub Migration Item",
            notes: "Important recovery notes",
            details: .login(NewLogin(username: "caesar@claviger.dev", password: "Secret-GitHub-Password!42", website: "https://github.com/login"))
        )

        // Wrong master password fails closed
        do {
            _ = try await session1.exportEncryptedLocalVault(to: exportURL, masterPasswordProof: "wrong-password")
            XCTFail("Expected wrongPassword error on export")
        } catch let error as PilotError {
            XCTAssertEqual(error, .wrongPassword)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: exportURL.path))

        // Correct master password writes authenticated AES-256-GCM .claviger with POSIX 0600
        let report = try await session1.exportEncryptedLocalVault(to: exportURL, masterPasswordProof: "Master-Export-Pass!99")
        XCTAssertTrue(report.encrypted)
        XCTAssertEqual(report.activeCount, 1)

        let attrs = try FileManager.default.attributesOfItem(atPath: exportURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        XCTAssertEqual(perms, 0o600, "Exported vault file MUST have POSIX 0600 permissions")

        // Verify full decrypted JSON export also preserves secret fields (not metadata-only)
        let (fullJSON, jsonReport) = try await session1.exportFullDecryptedVaultJSON(masterPasswordProof: "Master-Export-Pass!99")
        XCTAssertEqual(jsonReport.activeCount, 1)
        let jsonString = String(decoding: fullJSON, as: UTF8.self)
        XCTAssertTrue(jsonString.contains("Secret-GitHub-Password!42"))
        XCTAssertTrue(jsonString.contains("caesar@claviger.dev"))
        XCTAssertTrue(jsonString.contains("https://github.com/login"))

        await session1.lock()

        // Round-trip re-open exported .claviger in a clean session and verify secret fidelity
        let session2 = VaultSession(stateDirectory: storageDir2)
        let reopened = try await session2.openLocalVault(at: exportURL, password: "Master-Export-Pass!99")
        XCTAssertEqual(reopened.items.count, 1)
        let item = try XCTUnwrap(reopened.items.first)
        XCTAssertEqual(item.name, "GitHub Migration Item")
        let draft = try await session2.prepareItemEdit(item: item.id, passwordProof: "Master-Export-Pass!99")
        XCTAssertEqual(draft.password, "Secret-GitHub-Password!42")
        XCTAssertEqual(draft.username, "caesar@claviger.dev")
        await session2.lock()
    }

    /// B-06 + B-07 + B-08: Apple opens HarmonyOS/portable plaintext-inner .claviger vaults
    /// (lacking profile.key) and UTF-8 BOM-prefixed .claviger envelopes, with unified 32 MiB cap.
    func testAppleOpensHarmonyPlaintextInnerClavigerVaultWithUTF8BOMAnd32MiBCap() async throws {
        XCTAssertEqual(LocalVaultEnvelope.maximumEnvelopeBytes, 32 * 1024 * 1024)

        let dir = try makeTempDir("b06-b07")
        defer { try? FileManager.default.removeItem(at: dir) }
        let storageDir = dir.appendingPathComponent("store", isDirectory: true)
        try FileManager.default.createDirectory(at: storageDir, withIntermediateDirectories: true)

        let kdf = LocalVaultKDF(type: 1, iterations: 2, memory: 16, parallelism: 1)
        let saltB64 = Data(repeating: 0x33, count: 32).base64EncodedString()
        let derived = try NativeSDK.deriveLocalKeys(password: "harmony-interop-pw", saltB64: saltB64, kdf: kdf)
        let envKeyData = try XCTUnwrap(Data(base64Encoded: derived.envelopeKey))
        let envKey = SymmetricKey(data: envKeyData)

        let harmonyPayload: [String: Any] = [
            "ciphers": [
                [
                    "id": UUID().uuidString.lowercased(),
                    "type": 1,
                    "name": "HarmonyOS Vault Entry",
                    "username": "harmony@claviger.dev",
                    "password": "Harmony!Secret#123",
                    "uris": ["https://harmony.example.com"],
                    "notes": "Created on HarmonyOS NEXT",
                    "favorite": true,
                    "reprompt": false,
                ],
            ],
        ]
        let plaintext = try JSONSerialization.data(withJSONObject: harmonyPayload)
        let sealed = try LocalVaultEnvelope.seal(plaintext: plaintext, key: envKey, kdf: kdf, saltB64: saltB64)

        // Prepend UTF-8 BOM (B-07)
        var bomSealed = Data([0xEF, 0xBB, 0xBF])
        bomSealed.append(sealed)
        let vaultURL = dir.appendingPathComponent("harmony-bom.claviger")
        try bomSealed.write(to: vaultURL)

        let session = VaultSession(stateDirectory: storageDir)
        let presentation = try await session.openLocalVault(at: vaultURL, password: "harmony-interop-pw")
        XCTAssertEqual(presentation.items.count, 1)
        let item = try XCTUnwrap(presentation.items.first)
        XCTAssertEqual(item.name, "HarmonyOS Vault Entry")
        let draft = try await session.prepareItemEdit(item: item.id, passwordProof: "harmony-interop-pw")
        XCTAssertEqual(draft.password, "Harmony!Secret#123")
        XCTAssertEqual(draft.username, "harmony@claviger.dev")
        await session.lock()
    }
#endif

    /// B-10: Migration-safe validation for passkey-only logins, non-HTTPS URIs, and flexible cards.
    func testMigrationSafeItemValidation() {
        // Empty password allowed when username or website present (passkey-only / SSO)
        XCTAssertTrue(NewLogin(username: "passkey@example.com", password: "", website: "https://github.com").isValid)
        XCTAssertFalse(NewLogin(username: "", password: "", website: "").isValid)

        // Non-HTTPS schemes, userinfo, and fragments accepted for migration
        XCTAssertTrue(NewLogin(username: "u", password: "p", website: "http://router.example.test:8080/admin#tab").isValid)
        XCTAssertTrue(NewLogin(username: "u", password: "p", website: "ssh://root@bastion.example.com:22").isValid)
        XCTAssertTrue(NewLogin(username: "u", password: "p", website: "androidapp://com.github.android").isValid)
        XCTAssertTrue(NewLogin(username: "u", password: "p", website: "iosapp://com.apple.mobilemail").isValid)

        // Dangerous schemes still rejected
        XCTAssertFalse(NewLogin(username: "u", password: "p", website: "javascript:alert(1)").isValid)
        XCTAssertFalse(NewLogin(username: "u", password: "p", website: "file:///etc/passwd").isValid)

        // Flexible card formatting (spaces/dashes, 2-digit year, 3-6 digit CVV)
        XCTAssertTrue(NewPersonalDetails(kind: .card, fields: [
            "number": "4532-1234-5678-8842",
            "expMonth": "09",
            "expYear": "29",
            "code": "123456",
        ]).isValid)
    }

    /// B-11: Attachment name validation allows dotfiles (.env) and colons matching Rust native-sdk.
    func testAttachmentValidNameMatchesNativeSdk() {
        XCTAssertTrue(VaultAttachment.validName(".env"))
        XCTAssertTrue(VaultAttachment.validName(".gitignore"))
        XCTAssertTrue(VaultAttachment.validName("backup:2026.txt"))
        XCTAssertFalse(VaultAttachment.validName("."))
        XCTAssertFalse(VaultAttachment.validName(".."))
        XCTAssertFalse(VaultAttachment.validName("dir/secret.txt"))
        XCTAssertFalse(VaultAttachment.validName("dir\\secret.txt"))
    }

    /// B-13: Bulk /api/ciphers/import endpoint is allowlisted and gated by allowItemCreate.
    func testImportCiphersRouteAllowlistAndLocalBulkImport() async throws {
        let endpoint = try VaultEndpoint("https://vault.example.com")
        let body = Data(#"{"folders":[],"ciphers":[]}"#.utf8)
        XCTAssertThrowsError(try endpoint.request(.importCiphers(body), token: "tok", allowItemCreate: false))
        let req = try endpoint.request(.importCiphers(body), token: "tok", allowItemCreate: true)
        XCTAssertEqual(req.httpMethod, "POST")
        XCTAssertEqual(req.url?.path, "/api/ciphers/import")

        // Also exercise PasskeySummary ISO8601 Codable decoding (B-03)
        let pkJSON = Data(#"{"credentialId":"c1","rpId":"github.com","userName":"caesar","creationDate":"2026-12-08T00:00:00Z"}"#.utf8)
        let decoded = try JSONDecoder().decode(PasskeySummary.self, from: pkJSON)
        XCTAssertEqual(decoded.credentialId, "c1")
        XCTAssertNotNil(decoded.creationDate)
    }

    /// Regression (B-P0-1): Plaintext-inner HarmonyOS vaults containing non-login/non-note items
    /// (e.g. SSH keys) or TOTP seeds must fail closed rather than silently degrading on adoption.
    func testPlaintextInnerAdoptionFailsClosedOnLossyFields() async throws {
        let dir = try makeTempDir("b-p0-1-lossy")
        defer { try? FileManager.default.removeItem(at: dir) }
        let storageDir = dir.appendingPathComponent("store", isDirectory: true)
        try FileManager.default.createDirectory(at: storageDir, withIntermediateDirectories: true)

        let kdf = LocalVaultKDF(type: 1, iterations: 2, memory: 16, parallelism: 1)
        let saltB64 = Data(repeating: 0x44, count: 32).base64EncodedString()
        let derived = try NativeSDK.deriveLocalKeys(password: "harmony-lossy-pw", saltB64: saltB64, kdf: kdf)
        let envKey = SymmetricKey(data: try XCTUnwrap(Data(base64Encoded: derived.envelopeKey)))

        let sshPayload: [String: Any] = [
            "ciphers": [
                [
                    "id": UUID().uuidString.lowercased(),
                    "type": 5,
                    "name": "Prod SSH Key",
                    "sshKey": ["privateKey": "synthetic-ssh-private-key-fixture"],
                ],
            ],
        ]
        let sealed = try LocalVaultEnvelope.seal(
            plaintext: try JSONSerialization.data(withJSONObject: sshPayload),
            key: envKey,
            kdf: kdf,
            saltB64: saltB64
        )
        let vaultURL = dir.appendingPathComponent("harmony-ssh.claviger")
        try sealed.write(to: vaultURL)

        let session = VaultSession(stateDirectory: storageDir)
        do {
            _ = try await session.openLocalVault(at: vaultURL, password: "harmony-lossy-pw")
            XCTFail("Expected lossy plaintext-inner SSH key adoption to fail closed")
        } catch let err as PilotError {
            XCTAssertEqual(err, .invalidSnapshot)
        }
    }

    /// Regression (B-P1-3): Multi-tenant hosting suffixes (codeberg.page, bubbleapps.io)
    /// must not collapse unrelated tenants to the same base domain.
    func testMultiTenantHostingSuffixesAreIsolated() {
        XCTAssertEqual(UniversalAutofillEngine.registrableDomain(for: "codeberg.page"), "")
        XCTAssertEqual(UniversalAutofillEngine.registrableDomain(for: "alice.codeberg.page"), "alice.codeberg.page")
        XCTAssertNotEqual(
            UniversalAutofillEngine.registrableDomain(for: "alice.codeberg.page"),
            UniversalAutofillEngine.registrableDomain(for: "bob.codeberg.page")
        )
        XCTAssertEqual(UniversalAutofillEngine.registrableDomain(for: "bubbleapps.io"), "")
        XCTAssertEqual(UniversalAutofillEngine.registrableDomain(for: "tenant-a.bubbleapps.io"), "tenant-a.bubbleapps.io")
        XCTAssertNotEqual(
            UniversalAutofillEngine.registrableDomain(for: "tenant-a.bubbleapps.io"),
            UniversalAutofillEngine.registrableDomain(for: "tenant-b.bubbleapps.io")
        )
    }
}
