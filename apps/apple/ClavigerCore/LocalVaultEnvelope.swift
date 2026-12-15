import CryptoKit
import Darwin
import Foundation

public struct LocalVaultKDF: Codable, Equatable, Sendable {
    public let type: UInt32
    public let iterations: UInt32
    public let memory: UInt32?
    public let parallelism: UInt32?

    public static let defaultArgon2id = LocalVaultKDF(type: 1, iterations: 3, memory: 64, parallelism: 4)
    public static let extensionMaxArgon2MemoryMiB: UInt32 = 24

    public static var isRunningInIOSAppExtension: Bool {
        #if os(iOS)
        return Bundle.main.bundlePath.hasSuffix(".appex")
        #else
        return false
        #endif
    }

    public static func validateExtensionMemoryLimit(
        kdfType: UInt32,
        memoryMiB: UInt32?,
        inExtension: Bool = isRunningInIOSAppExtension
    ) throws {
        guard inExtension else { return }
        if kdfType == 1, let memoryMiB, memoryMiB > extensionMaxArgon2MemoryMiB {
            throw PilotError.extensionMemoryLimit
        }
    }

    public func validateExtensionMemoryLimit(inExtension: Bool = Self.isRunningInIOSAppExtension) throws {
        try Self.validateExtensionMemoryLimit(kdfType: type, memoryMiB: memory, inExtension: inExtension)
    }

    public init(type: UInt32, iterations: UInt32, memory: UInt32? = nil, parallelism: UInt32? = nil) {
        self.type = type
        self.iterations = iterations
        self.memory = memory
        self.parallelism = parallelism
    }

    var passwordSettings: PasswordSettings {
        PasswordSettings(type: type, iterations: iterations, memory: memory, parallelism: parallelism)
    }

    var dictionary: [String: Any] {
        var out: [String: Any] = ["type": type, "iterations": iterations]
        if let memory { out["memory"] = memory }
        if let parallelism { out["parallelism"] = parallelism }
        return out
    }
}

public struct LocalVaultEnvelope: Codable, Equatable, Sendable {
    public static let expectedMagic = "CLAVIGER_VAULT"
    public static let expectedVersion = 1
    public static let maximumEnvelopeBytes = 32 * 1024 * 1024

    public let magic: String
    public let version: Int
    public let kdf: LocalVaultKDF
    public let salt: String
    public let iv: String
    public let ciphertext: String
    public let hasKeyfile: Bool?

    public var canonicalAAD: Data {
        let mem = kdf.memory.map(String.init) ?? ""
        let par = kdf.parallelism.map(String.init) ?? ""
        let kf = (hasKeyfile == true) ? "\0kf1" : ""
        let header = "\(Self.expectedMagic)\0v\(version)\0\(kdf.type):\(kdf.iterations):\(mem):\(par)\0\(salt)\0\(iv)\(kf)"
        return Data(header.utf8)
    }

    public static func effectiveSaltB64(saltB64: String, keyfileData: Data?) throws -> String {
        guard let keyfileData else { return saltB64 }
        guard let saltBytes = Data(base64Encoded: saltB64), saltBytes.count == 32 else {
            throw PilotError.invalidSnapshot
        }
        var kfHasher = SHA256()
        kfHasher.update(data: Data("claviger-keyfile-v1\0".utf8))
        kfHasher.update(data: keyfileData)
        let kfHash = Data(kfHasher.finalize())

        var mixHasher = SHA256()
        mixHasher.update(data: saltBytes)
        mixHasher.update(data: kfHash)
        return Data(mixHasher.finalize()).base64EncodedString()
    }

    public static func generateKeyfile(at url: URL) throws -> Data {
        var bytes = Data(count: 32)
        let status = bytes.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
        }
        guard status == errSecSuccess else { throw PilotError.storage }
        try coordinatedAtomicWrite(bytes, to: url)
        return bytes
    }

    public static func seal(plaintext: Data, key: SymmetricKey, kdf: LocalVaultKDF, saltB64: String, hasKeyfile: Bool = false) throws -> Data {
        let nonce = AES.GCM.Nonce()
        let ivB64 = Data(nonce).base64EncodedString()
        let kfFlag: Bool? = hasKeyfile ? true : nil
        let placeholder = LocalVaultEnvelope(
            magic: expectedMagic,
            version: expectedVersion,
            kdf: kdf,
            salt: saltB64,
            iv: ivB64,
            ciphertext: "",
            hasKeyfile: kfFlag
        )
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: placeholder.canonicalAAD)
        let combined = sealed.ciphertext + sealed.tag
        let envelope = LocalVaultEnvelope(
            magic: expectedMagic,
            version: expectedVersion,
            kdf: kdf,
            salt: saltB64,
            iv: ivB64,
            ciphertext: combined.base64EncodedString(),
            hasKeyfile: kfFlag
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let encoded = try encoder.encode(envelope)
        guard encoded.count <= maximumEnvelopeBytes else {
            throw PilotError.invalidSnapshot
        }
        return encoded
    }

    public static func stripUTF8BOM(from data: Data) -> Data {
        if data.count >= 3, data[data.startIndex] == 0xEF,
           data[data.index(data.startIndex, offsetBy: 1)] == 0xBB,
           data[data.index(data.startIndex, offsetBy: 2)] == 0xBF {
            return data.dropFirst(3)
        }
        return data
    }

    public static func parseHeader(from data: Data) throws -> LocalVaultEnvelope {
        guard data.count <= maximumEnvelopeBytes else { throw PilotError.invalidSnapshot }
        let cleaned = stripUTF8BOM(from: data)
        let envelope = try JSONDecoder().decode(LocalVaultEnvelope.self, from: cleaned)
        guard envelope.magic == expectedMagic, envelope.version == expectedVersion else {
            throw PilotError.invalidSnapshot
        }
        guard let saltData = Data(base64Encoded: envelope.salt), saltData.count == 32,
              let ivData = Data(base64Encoded: envelope.iv), ivData.count == 12 else {
            throw PilotError.invalidSnapshot
        }
        return envelope
    }

    public static func open(envelopeData: Data, key: SymmetricKey) throws -> (LocalVaultEnvelope, Data) {
        let envelope = try parseHeader(from: envelopeData)
        guard let ivData = Data(base64Encoded: envelope.iv),
              let combined = Data(base64Encoded: envelope.ciphertext),
              combined.count >= 16 else {
            throw PilotError.invalidSnapshot
        }
        let nonce = try AES.GCM.Nonce(data: ivData)
        let ct = combined.prefix(combined.count - 16)
        let tag = combined.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        do {
            let plaintext = try AES.GCM.open(box, using: key, authenticating: envelope.canonicalAAD)
            return (envelope, plaintext)
        } catch {
            throw PilotError.wrongPassword
        }
    }

    // MARK: - Coordinated Atomic File I/O

    public static func coordinatedRead(at url: URL) throws -> Data {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        if let values = try? url.resourceValues(forKeys: [.isUbiquitousItemKey, .ubiquitousItemDownloadingStatusKey]),
           values.isUbiquitousItem == true,
           values.ubiquitousItemDownloadingStatus == .notDownloaded {
            try? FileManager.default.startDownloadingUbiquitousItem(at: url)
        }
        var coordinatorError: NSError?
        var readResult: Result<Data, Error>?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(readingItemAt: url, options: [], error: &coordinatorError) { coordinatedURL in
            readResult = Result { try Data(contentsOf: coordinatedURL) }
        }
        if let coordinatorError { throw coordinatorError }
        return try (readResult ?? .failure(PilotError.storage)).get()
    }

    public static func coordinatedAtomicWrite(_ data: Data, to url: URL) throws {
        try coordinatedUpdate(at: url) { _ in data }
    }

    public static func coordinatedAtomicCreate(_ data: Data, at url: URL) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        var coordinatorError: NSError?
        var writeResult: Result<Void, Error>?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(writingItemAt: url, options: [], error: &coordinatorError) { coordinatedURL in
            writeResult = Result {
                let fm = FileManager.default
                let parent = coordinatedURL.deletingLastPathComponent()
                try fm.createDirectory(at: parent, withIntermediateDirectories: true)
                let tempURL = parent.appendingPathComponent(".\(coordinatedURL.lastPathComponent).tmp-\(UUID().uuidString)")
                let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR)
                if fd < 0 {
                    throw PilotError.storage
                }
                let written: Bool = data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return true }
                    var offset = 0
                    while offset < raw.count {
                        let n = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                        if n <= 0 { return false }
                        offset += n
                    }
                    return true
                }
                let synced = written && (Darwin.fcntl(fd, F_FULLFSYNC) == 0 || Darwin.fsync(fd) == 0)
                Darwin.close(fd)
                guard synced else {
                    Darwin.unlink(tempURL.path)
                    throw PilotError.storage
                }
                if Darwin.renamex_np(tempURL.path, coordinatedURL.path, UInt32(RENAME_EXCL)) != 0 {
                    var err = errno
                    if err == ENOTSUP {
                        if Darwin.link(tempURL.path, coordinatedURL.path) == 0 {
                            Darwin.unlink(tempURL.path)
                            _ = Darwin.chmod(coordinatedURL.path, S_IRUSR | S_IWUSR)
                            return
                        }
                        err = errno
                    }
                    Darwin.unlink(tempURL.path)
                    if err == EEXIST {
                        throw CocoaError(.fileWriteFileExists, userInfo: [NSFilePathErrorKey: coordinatedURL.path])
                    }
                    throw PilotError.storage
                }
                _ = Darwin.chmod(coordinatedURL.path, S_IRUSR | S_IWUSR)
            }
        }
        if let coordinatorError { throw coordinatorError }
        try (writeResult ?? .failure(PilotError.storage)).get()
    }

    static func coordinatedUpdate(at url: URL, contents: (URL) throws -> Data) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        var coordinatorError: NSError?
        var writeResult: Result<Void, Error>?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(writingItemAt: url, options: .forReplacing, error: &coordinatorError) { coordinatedURL in
            writeResult = Result {
                let data = try contents(coordinatedURL)
                let fm = FileManager.default
                let parent = coordinatedURL.deletingLastPathComponent()
                try fm.createDirectory(at: parent, withIntermediateDirectories: true)
                let tempDir = try fm.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                         appropriateFor: coordinatedURL, create: true)
                defer { try? fm.removeItem(at: tempDir) }
                let tempURL = tempDir.appendingPathComponent(UUID().uuidString)
                let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR)
                guard fd >= 0 else { throw PilotError.storage }
                let written: Bool = data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return true }
                    var offset = 0
                    while offset < raw.count {
                        let n = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                        if n <= 0 { return false }
                        offset += n
                    }
                    return true
                }
                let synced = written && (Darwin.fcntl(fd, F_FULLFSYNC) == 0 || Darwin.fsync(fd) == 0)
                Darwin.close(fd)
                guard synced else { throw PilotError.storage }
                if fm.fileExists(atPath: coordinatedURL.path) {
                    _ = try fm.replaceItemAt(
                        coordinatedURL,
                        withItemAt: tempURL,
                        backupItemName: nil,
                        options: .usingNewMetadataOnly
                    )
                } else {
                    try fm.moveItem(at: tempURL, to: coordinatedURL)
                }
                guard Darwin.chmod(coordinatedURL.path, S_IRUSR | S_IWUSR) == 0 else {
                    throw PilotError.storage
                }
            }
        }
        if let coordinatorError { throw coordinatorError }
        try (writeResult ?? .failure(PilotError.storage)).get()
    }

    // MARK: - 3-Way Sync Payload Merge

    public static func mergeSyncPayloads(base: Data?, local: Data, remote: Data) throws -> Data {
        guard var localObj = try JSONSerialization.jsonObject(with: local) as? [String: Any],
              let remoteObj = try JSONSerialization.jsonObject(with: remote) as? [String: Any] else {
            throw PilotError.invalidSnapshot
        }
        let baseObj = base.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }

        localObj["ciphers"] = mergeCollection(
            base: baseObj?["ciphers"] as? [[String: Any]],
            local: localObj["ciphers"] as? [[String: Any]] ?? [],
            remote: remoteObj["ciphers"] as? [[String: Any]] ?? []
        )
        localObj["folders"] = mergeCollection(
            base: baseObj?["folders"] as? [[String: Any]],
            local: localObj["folders"] as? [[String: Any]] ?? [],
            remote: remoteObj["folders"] as? [[String: Any]] ?? []
        )
        // Unversioned maps merge by key. A local change wins a same-key conflict.
        for field in ["localAttachments", "profile"] {
            let base = baseObj?[field] as? [String: NSObject] ?? [:]
            let local = localObj[field] as? [String: NSObject] ?? [:]
            let remote = remoteObj[field] as? [String: NSObject] ?? [:]
            var merged = remote
            for key in Set(local.keys).union(base.keys) where local[key] != base[key] {
                merged[key] = local[key]
            }
            if localObj[field] != nil || remoteObj[field] != nil { localObj[field] = merged }
        }
        return try JSONSerialization.data(withJSONObject: localObj, options: [.sortedKeys])
    }

    static func revisionDate(_ value: Any?) -> Date? {
        guard let value = value as? String else { return nil }
        return (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(value))
            ?? (try? Date.ISO8601FormatStyle().parse(value))
    }

    private static func mergeCollection(
        base: [[String: Any]]?,
        local: [[String: Any]],
        remote: [[String: Any]]
    ) -> [[String: Any]] {
        func index(_ items: [[String: Any]]) -> [String: [String: Any]] {
            var map = [String: [String: Any]]()
            for item in items {
                if let id = (item["id"] as? String)?.lowercased() {
                    map[id] = item
                }
            }
            return map
        }
        let baseMap = base.map(index) ?? [:]
        let localMap = index(local)
        let remoteMap = index(remote)
        let allIDs = Set(localMap.keys).union(remoteMap.keys).sorted()

        var merged = [[String: Any]]()
        for id in allIDs {
            switch (baseMap[id], localMap[id], remoteMap[id]) {
            case (let base, let l?, let r?):
                if let base, NSDictionary(dictionary: l).isEqual(to: base) {
                    merged.append(r)
                } else if let base, NSDictionary(dictionary: r).isEqual(to: base) {
                    merged.append(l)
                } else {
                    let localDate = revisionDate(l["revisionDate"]) ?? .distantPast
                    let remoteDate = revisionDate(r["revisionDate"]) ?? .distantPast
                    merged.append(remoteDate > localDate ? r : l)
                }
            case (let b?, let l?, nil):
                if (revisionDate(l["revisionDate"]) ?? .distantPast) > (revisionDate(b["revisionDate"]) ?? .distantPast) {
                    merged.append(l)
                }
            case (let b?, nil, let r?):
                if (revisionDate(r["revisionDate"]) ?? .distantPast) > (revisionDate(b["revisionDate"]) ?? .distantPast) {
                    merged.append(r)
                }
            case (nil, let l?, nil):
                merged.append(l) // newly added locally
            case (nil, nil, let r?):
                merged.append(r) // newly added remotely
            case (_, nil, nil):
                break
            }
        }
        return merged
    }
}
