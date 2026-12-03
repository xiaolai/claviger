import XCTest
@testable import ClavigerMobileIndexing

final class LocalVaultFileNamingTests: XCTestCase {
    func testSanitizeFileNameDefaultsWhenEmptyOrWhitespace() throws {
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName(""), "vault-backup.dat")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("   \n\t  "), "vault-backup.dat")
    }

    func testSanitizeFileNameAppendsDatExtensionWhenMissing() throws {
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("Claviger"), "Claviger.dat")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("  personal-vault  "), "personal-vault.dat")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("my.vault.dat"), "my.vault.dat")
    }

    func testSanitizeFileNameRejectsPathTraversalAndSeparators() {
        let invalidNames = [
            ".",
            "..",
            "../secret",
            "../Library/Preferences/foo",
            "nested/vault",
            "/etc/passwd",
            "folder\\vault",
            "a..b",
            "vault\0.dat",
        ]
        for name in invalidNames {
            XCTAssertThrowsError(try LocalVaultFileNaming.sanitizeFileName(name), "Expected failure for '\(name)'") { error in
                XCTAssertEqual(error as? LocalVaultFileNamingError, .invalidFileName)
            }
        }
    }

    func testResolveNewVaultURLRejectsExistingFileOverwrite() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let firstURL = try LocalVaultFileNaming.resolveNewVaultURL(name: "Claviger", in: tempDir)
        XCTAssertEqual(firstURL.lastPathComponent, "Claviger.dat")
        XCTAssertEqual(firstURL.deletingLastPathComponent().standardizedFileURL.path, tempDir.standardizedFileURL.path)

        try Data("existing".utf8).write(to: firstURL)

        XCTAssertThrowsError(try LocalVaultFileNaming.resolveNewVaultURL(name: "Claviger", in: tempDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .fileAlreadyExists("Claviger.dat"))
        }
    }

    func testAtomicCreateRejectsCollisionWithoutOverwritingExistingVault() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let targetURL = try LocalVaultFileNaming.resolveNewVaultURL(name: "RaceVault", in: tempDir)
        let original = Data("original-vault-bytes".utf8)
        try original.write(to: targetURL, options: .withoutOverwriting)

        XCTAssertThrowsError(try Data("attacker-overwrite".utf8).write(to: targetURL, options: .withoutOverwriting)) { error in
            XCTAssertEqual((error as? CocoaError)?.code, .fileWriteFileExists)
        }
        XCTAssertEqual(try Data(contentsOf: targetURL), original)
    }
}
