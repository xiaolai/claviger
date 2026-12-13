import CryptoKit
import Darwin
import Foundation

public enum LocalVaultFileNamingError: LocalizedError, Equatable {
    case invalidFileName
    case fileAlreadyExists(String)
    case fileNotFound(String)
    case outsideVaultDirectory
    case notALocalVaultFile(String)
    case fileModifiedSinceSelection(String)
    case operationInProgress

    public var errorDescription: String? {
        switch self {
        case .invalidFileName:
            return "Vault name cannot be '.' or '..', and cannot contain path separators or '..'."
        case .fileAlreadyExists(let fileName):
            return "A local vault named '\(fileName)' already exists. Choose a different name or open the existing vault."
        case .fileNotFound(let fileName):
            return "Local vault file '\(fileName)' could not be found."
        case .outsideVaultDirectory:
            return "Only local vault files stored inside Claviger's device folder can be deleted here."
        case .notALocalVaultFile(let fileName):
            return "'\(fileName)' is not a valid Claviger local vault file and was not deleted."
        case .fileModifiedSinceSelection(let fileName):
            return "'\(fileName)' changed after it was selected. Review the vault list and try again."
        case .operationInProgress:
            return "Another vault operation is still in progress. Please wait a moment and try again."
        }
    }
}

public struct LocalVaultFileIdentity: Equatable, Sendable {
    public let device: Int32
    public let inode: UInt64
    public let byteSize: Int64
    public let sha256: Data

    public init(device: Int32, inode: UInt64, byteSize: Int64, sha256: Data) {
        self.device = device
        self.inode = inode
        self.byteSize = byteSize
        self.sha256 = sha256
    }
}

public struct LocalVaultFileEntry: Identifiable, Equatable, Sendable {
    public static let maximumOpenableBytes: Int64 = 32 * 1024 * 1024

    public let url: URL
    public let fileName: String
    public let byteSize: Int64
    public let modifiedAt: Date?
    public let identity: LocalVaultFileIdentity?

    public var id: String { url.standardizedFileURL.path }
    public var canOpen: Bool { byteSize <= Self.maximumOpenableBytes }

    public init(
        url: URL,
        fileName: String,
        byteSize: Int64,
        modifiedAt: Date?,
        identity: LocalVaultFileIdentity? = nil
    ) {
        self.url = url
        self.fileName = fileName
        self.byteSize = byteSize
        self.modifiedAt = modifiedAt
        self.identity = identity
    }
}

private struct LocalVaultEnvelopeProbe: Decodable {
    struct KDFProbe: Decodable {
        let type: UInt32
        let iterations: UInt32
    }

    let magic: String
    let version: Int
    let kdf: KDFProbe
    let salt: String
    let iv: String
    let ciphertext: String
}

public enum LocalVaultFileNaming {
    public static let defaultFileName = "vault-backup.dat"
    private static let expectedMagic = "CLAVIGER_VAULT"
    private static let expectedVersion = 1
    private static let maximumHeaderBytes = 64 * 1024
    private static let expectedSaltByteCount = 32
    private static let expectedIVByteCount = 12
    private static let minimumCiphertextByteCount = 16

    /// Sanitizes a user-supplied filename for creating a NEW local vault.
    /// Rejects path separators (`/`, `\`), `..` segments, NUL bytes, and `.`/`..` names.
    /// Empty or whitespace-only input falls back to `defaultName`.
    public static func sanitizeFileName(_ raw: String, defaultName: String = defaultFileName) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return defaultName
        }
        if trimmed.contains("/") || trimmed.contains("\\") || trimmed.contains("\0") || trimmed.contains("..") {
            throw LocalVaultFileNamingError.invalidFileName
        }
        if trimmed == "." || trimmed == ".." {
            throw LocalVaultFileNamingError.invalidFileName
        }
        let baseName = URL(fileURLWithPath: trimmed).lastPathComponent
        guard baseName == trimmed, !baseName.isEmpty, baseName != ".", baseName != ".." else {
            throw LocalVaultFileNamingError.invalidFileName
        }
        return baseName.contains(".") ? baseName : "\(baseName).dat"
    }

    private static func isSafeExistingFileName(_ fileName: String) -> Bool {
        guard !fileName.isEmpty,
              fileName != ".",
              fileName != "..",
              !fileName.contains("/"),
              !fileName.contains("\\"),
              !fileName.contains("\0") else {
            return false
        }
        return true
    }

    /// Returns true if `targetURL` resolves directly inside `directory` and is not a symlink escape.
    public static func isManagedLocalVaultURL(
        _ targetURL: URL,
        in directory: URL
    ) -> Bool {
        let fileName = targetURL.lastPathComponent
        guard isSafeExistingFileName(fileName) else {
            return false
        }
        let canonicalDirectory = directory.resolvingSymlinksInPath().standardizedFileURL.path
        let parentURL = targetURL.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL
        guard parentURL.path == canonicalDirectory else {
            return false
        }
        let linkCheck = try? targetURL.resourceValues(forKeys: [.isSymbolicLinkKey])
        if linkCheck?.isSymbolicLink == true {
            return false
        }
        return true
    }

    /// Streams `fd` in O(1) memory to compute its SHA-256 digest while extracting the top-level
    /// JSON envelope (stripping only the raw `"ciphertext"` string payload into a bounded header buffer)
    /// so `JSONDecoder` validates top-level structure, unescapes strings, and avoids nested-object spoofing.
    private static func validateEnvelope(fileDescriptor fd: Int32) -> (valid: Bool, identity: LocalVaultFileIdentity?, byteSize: Int64) {
        var info = stat()
        guard Darwin.fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size > 0 else {
            return (false, nil, 0)
        }

        let byteSize = Int64(info.st_size)
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        _ = try? handle.seek(toOffset: 0)

        var hasher = SHA256()
        var scanner = TopLevelEnvelopeScanner(maximumHeaderBytes: maximumHeaderBytes)
        var totalRead: Int64 = 0
        let chunkSize = 256 * 1024
        while let chunk = try? handle.read(upToCount: chunkSize), !chunk.isEmpty {
            hasher.update(data: chunk)
            totalRead += Int64(chunk.count)
            if !scanner.consume(chunk) {
                return (false, nil, 0)
            }
        }
        guard totalRead == byteSize,
              let result = scanner.finish(),
              let probe = try? JSONDecoder().decode(LocalVaultEnvelopeProbe.self, from: result.headerData),
              isValidProbe(probe, ciphertextLengthValid: result.ciphertextByteCount >= minimumCiphertextByteCount) else {
            return (false, nil, 0)
        }

        let digest = Data(hasher.finalize())
        let identity = LocalVaultFileIdentity(
            device: Int32(info.st_dev),
            inode: UInt64(info.st_ino),
            byteSize: byteSize,
            sha256: digest
        )
        return (true, identity, byteSize)
    }

    private static func isValidProbe(_ probe: LocalVaultEnvelopeProbe, ciphertextLengthValid: Bool) -> Bool {
        guard ciphertextLengthValid,
              probe.magic == expectedMagic,
              probe.version == expectedVersion,
              probe.kdf.type == 0 || probe.kdf.type == 1,
              probe.kdf.iterations >= 1,
              let saltData = Data(base64Encoded: probe.salt),
              saltData.count == expectedSaltByteCount,
              let ivData = Data(base64Encoded: probe.iv),
              ivData.count == expectedIVByteCount else {
            return false
        }
        return true
    }

    /// Verifies that `targetURL` is a non-symlink regular file containing a valid Claviger local vault envelope.
    public static func isValidLocalVaultFile(at targetURL: URL) -> Bool {
        let fd = Darwin.open(targetURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        return validateEnvelope(fileDescriptor: fd).valid
    }

    /// Returns a validated `LocalVaultFileEntry` for a single file URL inside `directory` without scanning siblings.
    public static func managedLocalVaultEntry(
        at targetURL: URL,
        in directory: URL
    ) -> LocalVaultFileEntry? {
        guard isManagedLocalVaultURL(targetURL, in: directory) else { return nil }
        let values = try? targetURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .contentModificationDateKey])
        guard values?.isSymbolicLink != true, values?.isRegularFile == true else { return nil }

        let fd = Darwin.open(targetURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        let probe = validateEnvelope(fileDescriptor: fd)
        guard probe.valid else { return nil }
        return LocalVaultFileEntry(
            url: targetURL,
            fileName: targetURL.lastPathComponent,
            byteSize: probe.byteSize,
            modifiedAt: values?.contentModificationDate,
            identity: probe.identity
        )
    }

    /// Lists valid Claviger local vault files directly inside `directory`, sorted newest first.
    public static func listLocalVaultFiles(
        in directory: URL,
        fileManager: FileManager = .default
    ) -> [LocalVaultFileEntry] {
        guard let urls = try? fileManager.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .contentModificationDateKey],
            options: [.skipsSubdirectoryDescendants]
        ) else {
            return []
        }

        let entries: [LocalVaultFileEntry] = urls.compactMap { url in
            managedLocalVaultEntry(at: url, in: directory)
        }

        return entries.sorted { lhs, rhs in
            let lDate = lhs.modifiedAt ?? .distantPast
            let rDate = rhs.modifiedAt ?? .distantPast
            if lDate != rDate { return lDate > rDate }
            return lhs.fileName.localizedStandardCompare(rhs.fileName) == .orderedAscending
        }
    }

    /// Resolves a safe target URL for a new local vault inside `directory` and fails if a file already exists there.
    public static func resolveNewVaultURL(
        name: String,
        in directory: URL,
        fileManager: FileManager = .default
    ) throws -> URL {
        let fileName = try sanitizeFileName(name)
        let targetURL = directory.appendingPathComponent(fileName, isDirectory: false)
        let canonicalParent = directory.resolvingSymlinksInPath().standardizedFileURL.path
        let resolvedParent = targetURL.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL.path
        guard resolvedParent == canonicalParent else {
            throw LocalVaultFileNamingError.invalidFileName
        }
        if fileManager.fileExists(atPath: targetURL.path) {
            throw LocalVaultFileNamingError.fileAlreadyExists(fileName)
        }
        return targetURL
    }

    /// Holds an exclusively locked, validated `(dirFD, fd)` pair across async pre-deletion logout
    /// so a lock conflict or modified file fails before mutating account state.
    public final class LockedDeletion: @unchecked Sendable {
        private let lock = NSLock()
        private var dirFD: Int32
        private var fd: Int32
        private let openStat: stat
        private let expectedIdentity: LocalVaultFileIdentity
        private let fileName: String
        private let coordinatedTarget: URL

        fileprivate init(
            dirFD: Int32,
            fd: Int32,
            openStat: stat,
            expectedIdentity: LocalVaultFileIdentity,
            fileName: String,
            coordinatedTarget: URL
        ) {
            self.dirFD = dirFD
            self.fd = fd
            self.openStat = openStat
            self.expectedIdentity = expectedIdentity
            self.fileName = fileName
            self.coordinatedTarget = coordinatedTarget
        }

        deinit {
            cancel()
        }

        public func cancel() {
            lock.lock()
            let curFD = fd
            let curDirFD = dirFD
            fd = -1
            dirFD = -1
            lock.unlock()
            if curFD >= 0 { Darwin.close(curFD) }
            if curDirFD >= 0 { Darwin.close(curDirFD) }
        }

        public func commitDelete() throws {
            lock.lock()
            let curFD = fd
            let curDirFD = dirFD
            guard curFD >= 0, curDirFD >= 0 else {
                lock.unlock()
                throw LocalVaultFileNamingError.operationInProgress
            }
            fd = -1
            dirFD = -1
            lock.unlock()
            defer {
                Darwin.close(curFD)
                Darwin.close(curDirFD)
            }

            var coordinatorError: NSError?
            var deleteResult: Result<Void, Error>?
            NSFileCoordinator().coordinate(writingItemAt: coordinatedTarget, options: .forDeleting, error: &coordinatorError) { _ in
                deleteResult = Result {
                    let probe = validateEnvelope(fileDescriptor: curFD)
                    guard probe.valid, let currentIdentity = probe.identity else {
                        throw LocalVaultFileNamingError.notALocalVaultFile(fileName)
                    }
                    guard currentIdentity == expectedIdentity else {
                        throw LocalVaultFileNamingError.fileModifiedSinceSelection(fileName)
                    }
                    var pathStat = stat()
                    guard Darwin.fstatat(curDirFD, fileName, &pathStat, AT_SYMLINK_NOFOLLOW) == 0 else {
                        if errno == ENOENT { throw LocalVaultFileNamingError.fileNotFound(fileName) }
                        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    }
                    guard (pathStat.st_mode & S_IFMT) == S_IFREG,
                          pathStat.st_dev == openStat.st_dev,
                          pathStat.st_ino == openStat.st_ino else {
                        throw LocalVaultFileNamingError.fileModifiedSinceSelection(fileName)
                    }
                    if Darwin.unlinkat(curDirFD, fileName, 0) != 0 {
                        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    }
                }
            }
            if let coordinatorError {
                throw coordinatorError
            }
            if let deleteResult {
                try deleteResult.get()
            }
        }
    }

    /// Acquires an exclusive non-blocking lock on `entry` and validates its identity and envelope
    /// so any lock conflict or replacement rejects before mutating account state.
    public static func prepareDeletion(
        _ entry: LocalVaultFileEntry,
        in directory: URL
    ) throws -> LockedDeletion {
        try openLockedDeletion(at: entry.url, in: directory, expectedIdentity: entry.identity)
    }

    /// Permanently deletes a verified Claviger local vault file entry, verifying device/inode/size/SHA-256 identity.
    public static func deleteLocalVaultFile(
        _ entry: LocalVaultFileEntry,
        in directory: URL
    ) throws {
        let locked = try prepareDeletion(entry, in: directory)
        try locked.commitDelete()
    }

    /// Permanently deletes a verified Claviger local vault file inside `directory` via coordinated descriptor-pinned `unlinkat`.
    /// Within the iOS App Sandbox container, all local vault writers coordinate through `NSFileCoordinator` and
    /// `O_EXLOCK | O_NONBLOCK` prevents blocking callers or colliding with active coordinated writers (Darwin lacks `funlinkat`).
    public static func deleteLocalVaultFile(
        at targetURL: URL,
        in directory: URL,
        expectedIdentity: LocalVaultFileIdentity? = nil,
        fileManager _: FileManager = .default
    ) throws {
        let locked = try openLockedDeletion(at: targetURL, in: directory, expectedIdentity: expectedIdentity)
        try locked.commitDelete()
    }

    private static func openLockedDeletion(
        at targetURL: URL,
        in directory: URL,
        expectedIdentity: LocalVaultFileIdentity?
    ) throws -> LockedDeletion {
        let fileName = targetURL.lastPathComponent
        guard isManagedLocalVaultURL(targetURL, in: directory) else {
            throw LocalVaultFileNamingError.outsideVaultDirectory
        }

        let canonicalDirectory = directory.resolvingSymlinksInPath().standardizedFileURL.path
        let dirFD = Darwin.open(canonicalDirectory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard dirFD >= 0 else {
            if errno == ENOENT { throw LocalVaultFileNamingError.fileNotFound(fileName) }
            throw LocalVaultFileNamingError.outsideVaultDirectory
        }

        var preStat = stat()
        guard Darwin.fstatat(dirFD, fileName, &preStat, AT_SYMLINK_NOFOLLOW) == 0 else {
            let err = errno
            Darwin.close(dirFD)
            if err == ENOENT { throw LocalVaultFileNamingError.fileNotFound(fileName) }
            throw LocalVaultFileNamingError.outsideVaultDirectory
        }
        guard (preStat.st_mode & S_IFMT) == S_IFREG else {
            Darwin.close(dirFD)
            throw LocalVaultFileNamingError.outsideVaultDirectory
        }

        let fd = Darwin.openat(dirFD, fileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_EXLOCK)
        guard fd >= 0 else {
            let err = errno
            Darwin.close(dirFD)
            switch err {
            case ENOENT:
                throw LocalVaultFileNamingError.fileNotFound(fileName)
            case EWOULDBLOCK:
                throw LocalVaultFileNamingError.operationInProgress
            case ELOOP, ENOTDIR, EACCES, EPERM, EOPNOTSUPP, ENXIO:
                throw LocalVaultFileNamingError.outsideVaultDirectory
            default:
                throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
            }
        }

        var openStat = stat()
        guard Darwin.fstat(fd, &openStat) == 0 else {
            let err = errno
            Darwin.close(fd)
            Darwin.close(dirFD)
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }
        guard (openStat.st_mode & S_IFMT) == S_IFREG else {
            Darwin.close(fd)
            Darwin.close(dirFD)
            throw LocalVaultFileNamingError.outsideVaultDirectory
        }

        let probe = validateEnvelope(fileDescriptor: fd)
        guard probe.valid, let currentIdentity = probe.identity else {
            Darwin.close(fd)
            Darwin.close(dirFD)
            throw LocalVaultFileNamingError.notALocalVaultFile(fileName)
        }

        if let expectedIdentity, currentIdentity != expectedIdentity {
            Darwin.close(fd)
            Darwin.close(dirFD)
            throw LocalVaultFileNamingError.fileModifiedSinceSelection(fileName)
        }

        let coordinatedTarget = URL(fileURLWithPath: canonicalDirectory, isDirectory: true)
            .appendingPathComponent(fileName, isDirectory: false)
        return LockedDeletion(
            dirFD: dirFD,
            fd: fd,
            openStat: openStat,
            expectedIdentity: expectedIdentity ?? currentIdentity,
            fileName: fileName,
            coordinatedTarget: coordinatedTarget
        )
    }
}

/// Bounded-memory top-level JSON scanner that replaces only the top-level `"ciphertext"` string value
/// with a tiny placeholder while preserving every other top-level field verbatim for `JSONDecoder`.
private struct TopLevelEnvelopeScanner {
    private enum RootPhase {
        case bom0
        case bom1
        case bom2
        case beforeOpenBrace
        case insideRoot
        case afterCloseBrace
    }

    private enum TopLevelSlot {
        case expectKeyOrEnd
        case expectColon
        case expectValue
        case afterValue
    }

    private let maximumHeaderBytes: Int
    private var rootPhase: RootPhase = .bom0
    private var slot: TopLevelSlot = .expectKeyOrEnd
    private var braceDepth = 0
    private var bracketDepth = 0
    private var inString = false
    private var escaped = false
    private var readingTopKey = false
    private var currentKeyBytes = Data()
    private var currentKeyIsCiphertext = false
    private var skippingCiphertextString = false
    private var ciphertextEscapeBytes = Data()
    private var ciphertextBuffer = Data()
    private var ciphertextPaddingCount = 0
    private var ciphertextDecodedBytes = 0
    private var ciphertextValid = true
    private var seenCiphertext = false
    private var headerData = Data()

    init(maximumHeaderBytes: Int) {
        self.maximumHeaderBytes = maximumHeaderBytes
    }

    mutating func consume(_ chunk: Data) -> Bool {
        for byte in chunk {
            if !step(byte) {
                return false
            }
        }
        return true
    }

    func finish() -> (headerData: Data, ciphertextByteCount: Int)? {
        guard rootPhase == .afterCloseBrace,
              braceDepth == 0,
              bracketDepth == 0,
              !inString,
              !skippingCiphertextString,
              ciphertextEscapeBytes.isEmpty,
              seenCiphertext,
              ciphertextValid else {
            return nil
        }
        return (headerData, ciphertextDecodedBytes)
    }

    private mutating func appendHeaderByte(_ byte: UInt8) -> Bool {
        guard headerData.count < maximumHeaderBytes else { return false }
        headerData.append(byte)
        return true
    }

    private mutating func appendHeaderPlaceholder() -> Bool {
        let placeholder = "\"placeholder\""
        guard headerData.count + placeholder.utf8.count <= maximumHeaderBytes else { return false }
        headerData.append(contentsOf: placeholder.utf8)
        return true
    }

    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }

    private mutating func step(_ byte: UInt8) -> Bool {
        switch rootPhase {
        case .bom0:
            if byte == 0xEF {
                rootPhase = .bom1
                return true
            }
            rootPhase = .beforeOpenBrace
            return step(byte)
        case .bom1:
            guard byte == 0xBB else { return false }
            rootPhase = .bom2
            return true
        case .bom2:
            guard byte == 0xBF else { return false }
            rootPhase = .beforeOpenBrace
            return true
        case .beforeOpenBrace:
            if Self.isWhitespace(byte) { return true }
            guard byte == 0x7B else { return false } // '{'
            rootPhase = .insideRoot
            braceDepth = 1
            slot = .expectKeyOrEnd
            return appendHeaderByte(byte)
        case .afterCloseBrace:
            return Self.isWhitespace(byte)
        case .insideRoot:
            if skippingCiphertextString {
                return consumeCiphertextByte(byte)
            }
            if !appendHeaderByte(byte) {
                return false
            }
            return consumeStructuralByte(byte)
        }
    }

    private mutating func appendCiphertextBase64Byte(_ byte: UInt8) -> Bool {
        guard !Self.isWhitespace(byte) else {
            ciphertextValid = false
            return false
        }
        if byte == 0x3D { // '='
            ciphertextPaddingCount += 1
            guard ciphertextPaddingCount <= 2 else {
                ciphertextValid = false
                return false
            }
            ciphertextBuffer.append(byte)
            return true
        }
        if ciphertextPaddingCount > 0 {
            ciphertextValid = false
            return false
        }
        ciphertextBuffer.append(byte)
        return flushCiphertextQuadIfNeeded()
    }

    private mutating func consumeCiphertextByte(_ byte: UInt8) -> Bool {
        if !ciphertextEscapeBytes.isEmpty {
            ciphertextEscapeBytes.append(byte)
            if ciphertextEscapeBytes.count == 2 {
                switch byte {
                case 0x2F: // '\/'
                    ciphertextEscapeBytes.removeAll(keepingCapacity: true)
                    return appendCiphertextBase64Byte(0x2F)
                case 0x75: // '\u' -> collect 4 hex digits
                    return true
                default:
                    ciphertextValid = false
                    return false
                }
            }
            if ciphertextEscapeBytes.count < 6 {
                guard Self.isHexDigit(byte) else {
                    ciphertextValid = false
                    return false
                }
                return true
            }
            // Complete \uXXXX escape (count == 6)
            guard Self.isHexDigit(byte),
                  let hexString = String(data: ciphertextEscapeBytes.dropFirst(2), encoding: .ascii),
                  let codeUnit = UInt16(hexString, radix: 16),
                  codeUnit <= 0x7F else {
                ciphertextValid = false
                return false
            }
            ciphertextEscapeBytes.removeAll(keepingCapacity: true)
            return appendCiphertextBase64Byte(UInt8(codeUnit))
        }
        if byte == 0x5C { // '\'
            ciphertextEscapeBytes.removeAll(keepingCapacity: true)
            ciphertextEscapeBytes.append(byte)
            return true
        }
        if byte == 0x22 { // closing '"'
            skippingCiphertextString = false
            slot = .afterValue
            if !ciphertextBuffer.isEmpty {
                if let decoded = Data(base64Encoded: ciphertextBuffer) {
                    ciphertextDecodedBytes += decoded.count
                } else {
                    ciphertextValid = false
                    return false
                }
                ciphertextBuffer.removeAll(keepingCapacity: true)
            }
            return appendHeaderPlaceholder()
        }
        guard byte >= 0x20 else { return false }
        return appendCiphertextBase64Byte(byte)
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39)
            || (byte >= 0x41 && byte <= 0x46)
            || (byte >= 0x61 && byte <= 0x66)
    }

    private mutating func flushCiphertextQuadIfNeeded() -> Bool {
        guard ciphertextBuffer.count >= 1024 else { return true }
        let usable = (ciphertextBuffer.count / 4) * 4
        guard usable > 0 else { return true }
        let slice = ciphertextBuffer.prefix(usable)
        guard let decoded = Data(base64Encoded: slice) else {
            ciphertextValid = false
            return false
        }
        ciphertextDecodedBytes += decoded.count
        ciphertextBuffer.removeFirst(usable)
        return true
    }

    private mutating func consumeStructuralByte(_ byte: UInt8) -> Bool {
        if inString {
            if readingTopKey {
                guard currentKeyBytes.count < 256 else { return false }
                currentKeyBytes.append(byte)
            }
            if escaped {
                escaped = false
                return true
            }
            if byte == 0x5C { // '\'
                escaped = true
                return true
            }
            if byte == 0x22 { // '"'
                inString = false
                if readingTopKey {
                    readingTopKey = false
                    // Decode the full JSON string literal so escaped keys (e.g. \u0063iphertext) match JSONDecoder.
                    var literal = Data([0x22])
                    literal.append(currentKeyBytes)
                    guard let decodedKey = try? JSONDecoder().decode(String.self, from: literal) else {
                        return false
                    }
                    currentKeyIsCiphertext = (decodedKey == "ciphertext")
                    slot = .expectColon
                } else if braceDepth == 1 && bracketDepth == 0 && slot == .expectValue {
                    slot = .afterValue
                }
            }
            return true
        }

        if braceDepth == 1 && bracketDepth == 0 {
            if Self.isWhitespace(byte) { return true }
            switch slot {
            case .expectKeyOrEnd:
                if byte == 0x7D { // '}'
                    braceDepth = 0
                    rootPhase = .afterCloseBrace
                    return true
                }
                guard byte == 0x22 else { return false }
                inString = true
                readingTopKey = true
                currentKeyBytes.removeAll(keepingCapacity: true)
                return true
            case .expectColon:
                guard byte == 0x3A else { return false } // ':'
                slot = .expectValue
                return true
            case .expectValue:
                if byte == 0x22 {
                    if currentKeyIsCiphertext {
                        if seenCiphertext {
                            ciphertextValid = false
                            return false
                        }
                        // Replace the just-appended '"' and stream ciphertext without storing it in headerData.
                        _ = headerData.popLast()
                        seenCiphertext = true
                        ciphertextPaddingCount = 0
                        currentKeyIsCiphertext = false
                        skippingCiphertextString = true
                        ciphertextBuffer.removeAll(keepingCapacity: true)
                        return true
                    }
                    inString = true
                    return true
                }
                if byte == 0x7B { // '{'
                    braceDepth += 1
                    currentKeyIsCiphertext = false
                    return true
                }
                if byte == 0x5B { // '['
                    bracketDepth += 1
                    currentKeyIsCiphertext = false
                    return true
                }
                if byte == 0x2C { // ',' (for scalar primitive value ended)
                    slot = .expectKeyOrEnd
                    currentKeyIsCiphertext = false
                    return true
                }
                if byte == 0x7D { // '}' (scalar value ended right before object close)
                    braceDepth = 0
                    rootPhase = .afterCloseBrace
                    return true
                }
                return true
            case .afterValue:
                if byte == 0x2C { // ','
                    slot = .expectKeyOrEnd
                    return true
                }
                if byte == 0x7D { // '}'
                    braceDepth = 0
                    rootPhase = .afterCloseBrace
                    return true
                }
                return false
            }
        }

        // Inside nested object/array at braceDepth >= 2 or bracketDepth >= 1
        switch byte {
        case 0x22:
            inString = true
        case 0x7B:
            braceDepth += 1
        case 0x7D:
            braceDepth -= 1
            if braceDepth < 0 { return false }
            if braceDepth == 1 && bracketDepth == 0 {
                slot = .afterValue
            }
        case 0x5B:
            bracketDepth += 1
        case 0x5D:
            bracketDepth -= 1
            if bracketDepth < 0 { return false }
            if braceDepth == 1 && bracketDepth == 0 {
                slot = .afterValue
            }
        default:
            break
        }
        return true
    }
}
