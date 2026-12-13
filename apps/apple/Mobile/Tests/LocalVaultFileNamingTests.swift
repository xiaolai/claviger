import XCTest
@testable import ClavigerMobileIndexing

final class LocalVaultFileNamingTests: XCTestCase {
    private static func makeEnvelopeJSON(
        saltByteCount: Int = 32,
        ivByteCount: Int = 12,
        ciphertextByteCount: Int = 32,
        fillByte: UInt8 = 0x11
    ) -> Data {
        let salt = Data(repeating: fillByte, count: saltByteCount).base64EncodedString()
        let iv = Data(repeating: 0x22, count: ivByteCount).base64EncodedString()
        let ciphertext = Data(repeating: 0x33, count: ciphertextByteCount).base64EncodedString()
        return Data("""
            {"magic":"CLAVIGER_VAULT","version":1,"kdf":{"type":1,"iterations":3,"memory":64,"parallelism":4},"salt":"\(salt)","iv":"\(iv)","ciphertext":"\(ciphertext)"}
            """.utf8)
    }

    private let sampleVaultEnvelope = LocalVaultFileNamingTests.makeEnvelopeJSON()

    func testSanitizeFileNameAppendsDatExtensionWhenMissing() throws {
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("Claviger"), "Claviger.dat")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("  personal  "), "personal.dat")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("work.dat"), "work.dat")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("backup.claviger"), "backup.claviger")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("personal.backup"), "personal.backup")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName(".personal.backup"), ".personal.backup")
    }

    func testSanitizeFileNameDefaultsWhenEmptyOrWhitespace() throws {
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName(""), "vault-backup.dat")
        XCTAssertEqual(try LocalVaultFileNaming.sanitizeFileName("   \n "), "vault-backup.dat")
    }

    func testSanitizeFileNameRejectsPathTraversalAndSeparators() {
        for invalid in [".", "..", "../escape", "a/b", "a\\b", "sub/../vault.dat"] {
            XCTAssertThrowsError(try LocalVaultFileNaming.sanitizeFileName(invalid), "Expected invalid for \(invalid)") { error in
                XCTAssertEqual(error as? LocalVaultFileNamingError, .invalidFileName)
            }
        }
    }

    func testResolveNewVaultURLRejectsExistingFileOverwrite() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-naming-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let first = try LocalVaultFileNaming.resolveNewVaultURL(name: "Claviger", in: tempDir)
        XCTAssertEqual(first.lastPathComponent, "Claviger.dat")
        try sampleVaultEnvelope.write(to: first, options: .atomic)

        XCTAssertThrowsError(try LocalVaultFileNaming.resolveNewVaultURL(name: "Claviger", in: tempDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .fileAlreadyExists("Claviger.dat"))
        }
    }

    func testAtomicCreateRejectsCollisionWithoutOverwritingExistingVault() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-collision-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let originalData = sampleVaultEnvelope
        let target = tempDir.appendingPathComponent("Claviger.dat", isDirectory: false)
        try originalData.write(to: target, options: .atomic)

        XCTAssertThrowsError(try Data("replacement".utf8).write(to: target, options: .withoutOverwriting))
        XCTAssertEqual(try Data(contentsOf: target), originalData)
    }

    func testListAndDeleteSupportsLegacyDoubleDotCustomExtensionAndLeadingDot() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-delete-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let older = tempDir.appendingPathComponent("Alpha.dat", isDirectory: false)
        let legacyDoubleDot = tempDir.appendingPathComponent("work..backup.dat", isDirectory: false)
        let custom = tempDir.appendingPathComponent("personal.backup", isDirectory: false)
        let hidden = tempDir.appendingPathComponent(".personal.backup", isDirectory: false)
        let stagingLike = tempDir.appendingPathComponent(".claviger-deleting-personal.dat", isDirectory: false)
        try sampleVaultEnvelope.write(to: older, options: .atomic)
        try sampleVaultEnvelope.write(to: legacyDoubleDot, options: .atomic)
        try sampleVaultEnvelope.write(to: custom, options: .atomic)
        try sampleVaultEnvelope.write(to: hidden, options: .atomic)
        try sampleVaultEnvelope.write(to: stagingLike, options: .atomic)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1_600_000_000)], ofItemAtPath: older.path)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1_700_000_000)], ofItemAtPath: legacyDoubleDot.path)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1_800_000_000)], ofItemAtPath: custom.path)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1_900_000_000)], ofItemAtPath: hidden.path)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 2_000_000_000)], ofItemAtPath: stagingLike.path)

        let listed = LocalVaultFileNaming.listLocalVaultFiles(in: tempDir)
        XCTAssertEqual(listed.map(\.fileName), [".claviger-deleting-personal.dat", ".personal.backup", "personal.backup", "work..backup.dat", "Alpha.dat"])

        try LocalVaultFileNaming.deleteLocalVaultFile(listed[4], in: tempDir)
        XCTAssertFalse(FileManager.default.fileExists(atPath: older.path))

        let recreated = try LocalVaultFileNaming.resolveNewVaultURL(name: "Alpha", in: tempDir)
        XCTAssertEqual(recreated.lastPathComponent, "Alpha.dat")
        try sampleVaultEnvelope.write(to: recreated, options: .withoutOverwriting)
        XCTAssertTrue(FileManager.default.fileExists(atPath: recreated.path))

        for entry in listed.prefix(4) {
            try LocalVaultFileNaming.deleteLocalVaultFile(entry, in: tempDir)
            XCTAssertFalse(FileManager.default.fileExists(atPath: entry.url.path))
        }
    }

    func testListAndDeleteSupportsLargeVaultExceeding32MiB() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-large-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let largeURL = tempDir.appendingPathComponent("LargeAttachments.dat", isDirectory: false)
        let rawSalt = Data([0xFF, 0x3F] + Array(repeating: UInt8(0x11), count: 30)).base64EncodedString()
        let rawIV = Data([0xFF, 0x3F] + Array(repeating: UInt8(0x22), count: 10)).base64EncodedString()
        // Exercise JSON-escaped forward slashes (`\/`) across salt, iv, and ciphertext.
        let escapedSalt = rawSalt.replacingOccurrences(of: "/", with: "\\/")
        let escapedIV = rawIV.replacingOccurrences(of: "/", with: "\\/")
        let prefix = Data("{\"\\u0063iphertext\":\"\\/\\u002F\\/\\/".utf8)
        let chunk = Data(repeating: 0x41, count: 1024 * 1024) // 'A' (valid base64)
        let suffix = Data("\",\"iv\":\"\(escapedIV)\",\"kdf\":{\"iterations\":3,\"memory\":64,\"parallelism\":4,\"type\":1},\"magic\":\"CLAVIGER_VAULT\",\"salt\":\"\(escapedSalt)\",\"version\":1}".utf8)

        FileManager.default.createFile(atPath: largeURL.path, contents: nil)
        let handle = try FileHandle(forWritingTo: largeURL)
        try handle.write(contentsOf: prefix)
        for _ in 0..<33 {
            try handle.write(contentsOf: chunk)
        }
        try handle.write(contentsOf: suffix)
        try handle.close()

        let listed = LocalVaultFileNaming.listLocalVaultFiles(in: tempDir)
        XCTAssertEqual(listed.map(\.fileName), ["LargeAttachments.dat"])
        XCTAssertFalse(listed[0].canOpen)
        try LocalVaultFileNaming.deleteLocalVaultFile(listed[0], in: tempDir)
        XCTAssertFalse(FileManager.default.fileExists(atPath: largeURL.path))
    }

    func testDeleteRejectsReplacedFileReplacedDirectoryOrdinaryMalformedOutsideSymlinkAndMissing() throws {
        let rootDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-safety-\(UUID().uuidString)", isDirectory: true)
        let docsDir = rootDir.appendingPathComponent("Documents", isDirectory: true)
        let outsideDir = rootDir.appendingPathComponent("Outside", isDirectory: true)
        try FileManager.default.createDirectory(at: docsDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: outsideDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: rootDir) }

        // Inode identity check rejects a replacement vault written at the same path after selection.
        let targetURL = docsDir.appendingPathComponent("Swapped.dat", isDirectory: false)
        try sampleVaultEnvelope.write(to: targetURL, options: .atomic)
        let selectedEntry = try XCTUnwrap(LocalVaultFileNaming.managedLocalVaultEntry(at: targetURL, in: docsDir))
        let replacementData = Self.makeEnvelopeJSON(fillByte: 0x99)
        try replacementData.write(to: targetURL, options: .atomic)
        XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(selectedEntry, in: docsDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .fileModifiedSinceSelection("Swapped.dat"))
        }
        XCTAssertEqual(try Data(contentsOf: targetURL), replacementData)

        // Content SHA-256 identity check rejects an in-place rewrite that preserves device/inode/size.
        let inPlaceURL = docsDir.appendingPathComponent("InPlace.dat", isDirectory: false)
        try sampleVaultEnvelope.write(to: inPlaceURL, options: .atomic)
        let inPlaceEntry = try XCTUnwrap(LocalVaultFileNaming.managedLocalVaultEntry(at: inPlaceURL, in: docsDir))
        let handle = try FileHandle(forUpdating: inPlaceURL)
        defer { try? handle.close() }
        try handle.seek(toOffset: 0)
        try handle.write(contentsOf: replacementData)
        try handle.truncate(atOffset: UInt64(replacementData.count))
        XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(inPlaceEntry, in: docsDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .fileModifiedSinceSelection("InPlace.dat"))
        }
        XCTAssertEqual(try Data(contentsOf: inPlaceURL), replacementData)

        // Replacement directory is never recursively deleted.
        let dirVictim = docsDir.appendingPathComponent("DirNotVault.dat", isDirectory: true)
        try FileManager.default.createDirectory(at: dirVictim, withIntermediateDirectories: true)
        try Data("keep".utf8).write(to: dirVictim.appendingPathComponent("inside.txt"), options: .atomic)
        XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(at: dirVictim, in: docsDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .outsideVaultDirectory)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: dirVictim.appendingPathComponent("inside.txt").path))

        let ordinaryDat = docsDir.appendingPathComponent("notes.dat", isDirectory: false)
        try Data("ordinary-non-vault-notes".utf8).write(to: ordinaryDat, options: .atomic)
        let malformedJson = docsDir.appendingPathComponent("short-fields.dat", isDirectory: false)
        try Self.makeEnvelopeJSON(saltByteCount: 4, ivByteCount: 2, ciphertextByteCount: 6).write(to: malformedJson, options: .atomic)
        let nestedSpoof = docsDir.appendingPathComponent("nested-spoof.dat", isDirectory: false)
        let innerEnvelope = String(decoding: sampleVaultEnvelope, as: UTF8.self)
        try Data("{\"unrelated\":true,\"nested\":\(innerEnvelope)}".utf8).write(to: nestedSpoof, options: .atomic)
        let badEscape = docsDir.appendingPathComponent("bad-escape.dat", isDirectory: false)
        let badSalt = Data(repeating: 0x11, count: 32).base64EncodedString()
        let badIV = Data(repeating: 0x22, count: 12).base64EncodedString()
        try Data("{\"magic\":\"CLAVIGER_VAULT\",\"version\":1,\"kdf\":{\"type\":1,\"iterations\":3},\"salt\":\"\(badSalt)\",\"iv\":\"\(badIV)\",\"ciphertext\":\"\\uZZZZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}".utf8).write(to: badEscape, options: .atomic)
        let midPadCiphertext = String(repeating: "AA==AAAA", count: 200)
        let midPadding = docsDir.appendingPathComponent("mid-padding.dat", isDirectory: false)
        try Data("{\"magic\":\"CLAVIGER_VAULT\",\"version\":1,\"kdf\":{\"type\":1,\"iterations\":3},\"salt\":\"\(badSalt)\",\"iv\":\"\(badIV)\",\"ciphertext\":\"\(midPadCiphertext)\"}".utf8).write(to: midPadding, options: .atomic)
        let floodPadding = docsDir.appendingPathComponent("flood-padding.dat", isDirectory: false)
        try Data("{\"magic\":\"CLAVIGER_VAULT\",\"version\":1,\"kdf\":{\"type\":1,\"iterations\":3},\"salt\":\"\(badSalt)\",\"iv\":\"\(badIV)\",\"ciphertext\":\"\(String(repeating: "=", count: 4096))\"}".utf8).write(to: floodPadding, options: .atomic)
        let spacedCiphertext = docsDir.appendingPathComponent("spaced-ciphertext.dat", isDirectory: false)
        try Data("{\"magic\":\"CLAVIGER_VAULT\",\"version\":1,\"kdf\":{\"type\":1,\"iterations\":3},\"salt\":\"\(badSalt)\",\"iv\":\"\(badIV)\",\"ciphertext\":\"AAAA BBBB CCCC DDDD EEEE FFFF\"}".utf8).write(to: spacedCiphertext, options: .atomic)
        let duplicateCiphertext = docsDir.appendingPathComponent("dup-ciphertext.dat", isDirectory: false)
        try Data("{\"magic\":\"CLAVIGER_VAULT\",\"version\":1,\"kdf\":{\"type\":1,\"iterations\":3},\"salt\":\"\(badSalt)\",\"iv\":\"\(badIV)\",\"ciphertext\":\"AAAAAAAAAAA=\",\"ciphertext\":\"BBBBBBBBBBB=\"}".utf8).write(to: duplicateCiphertext, options: .atomic)
        let fifoURL = docsDir.appendingPathComponent("pipe-stall.dat", isDirectory: false)
        XCTAssertEqual(Darwin.mkfifo(fifoURL.path, 0o600), 0)

        XCTAssertEqual(LocalVaultFileNaming.listLocalVaultFiles(in: docsDir).map(\.fileName).sorted(), ["InPlace.dat", "Swapped.dat"])
        for badURL in [ordinaryDat, malformedJson, nestedSpoof, badEscape, midPadding, floodPadding, spacedCiphertext, duplicateCiphertext] {
            XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(at: badURL, in: docsDir)) { error in
                XCTAssertEqual(error as? LocalVaultFileNamingError, .notALocalVaultFile(badURL.lastPathComponent))
            }
            XCTAssertTrue(FileManager.default.fileExists(atPath: badURL.path))
        }

        let outsideVault = outsideDir.appendingPathComponent("Secret.dat", isDirectory: false)
        try sampleVaultEnvelope.write(to: outsideVault, options: .atomic)

        XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(at: outsideVault, in: docsDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .outsideVaultDirectory)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: outsideVault.path))

        let symlinkVault = docsDir.appendingPathComponent("LinkVault.dat", isDirectory: false)
        try FileManager.default.createSymbolicLink(at: symlinkVault, withDestinationURL: outsideVault)
        XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(at: symlinkVault, in: docsDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .outsideVaultDirectory)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: outsideVault.path))

        XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(at: fifoURL, in: docsDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .outsideVaultDirectory)
        }

        let missingVault = docsDir.appendingPathComponent("Missing.dat", isDirectory: false)
        XCTAssertThrowsError(try LocalVaultFileNaming.deleteLocalVaultFile(at: missingVault, in: docsDir)) { error in
            XCTAssertEqual(error as? LocalVaultFileNamingError, .fileNotFound("Missing.dat"))
        }
    }
}
