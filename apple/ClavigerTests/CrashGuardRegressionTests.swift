import Darwin
import Foundation
import Testing
@testable import ClavigerCore

@Test func extensionMemoryLimitRejectsArgon2Over24MiBInExtension() throws {
    let highArgon2 = LocalVaultKDF(type: 1, iterations: 3, memory: 64, parallelism: 4)
    #expect(throws: PilotError.extensionMemoryLimit) {
        try highArgon2.validateExtensionMemoryLimit(inExtension: true)
    }
    try highArgon2.validateExtensionMemoryLimit(inExtension: false)

    let safeArgon2 = LocalVaultKDF(type: 1, iterations: 3, memory: 24, parallelism: 2)
    try safeArgon2.validateExtensionMemoryLimit(inExtension: true)

    let pbkdf2 = LocalVaultKDF(type: 0, iterations: 600_000)
    try pbkdf2.validateExtensionMemoryLimit(inExtension: true)
}

@Test func metadataOnlyProbeReadsAccountWithoutFullPayloadDecode() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-meta-probe-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let storage = VaultStorage(directory: directory)
    let account = Account(server: "https://vault.example.test", id: UUID(), email: "probe@example.test", device: UUID())
    let settings = PasswordSettings(type: 0, iterations: 600_000)
    let largePayload = Data(repeating: UInt8(ascii: "x"), count: 128 * 1024)
    let snapshot = Snapshot(account: account, settings: settings, wrappedKey: "wrapped-key-probe", payload: largePayload)
    try storage.save(StoredVault(snapshot: snapshot, refresh: "refresh-token"))

    let metaFile = directory.appendingPathComponent("snapshot.meta.v1.sealed")
    #expect(FileManager.default.fileExists(atPath: metaFile.path))
    let metaSize = (try FileManager.default.attributesOfItem(atPath: metaFile.path)[.size] as? Int) ?? Int.max
    #expect(metaSize < 4096)

    // Corrupting snapshot.v1.sealed bytes after save proves readMetadata() does NOT read/decrypt the full payload.
    let fullFile = directory.appendingPathComponent("snapshot.v1.sealed")
    try Data("corrupted-full-payload".utf8).write(to: fullFile)

    let meta = try storage.readMetadata()
    #expect(meta?.account == account)
    #expect(meta?.wrappedKey == "wrapped-key-probe")

    let session = VaultSession(stateDirectory: directory)
    let probe = try await session.probeOfflineMetadata()
    #expect(probe.account?.server == account.server)
    #expect(probe.account?.email == account.email)
    await session.lock()

    try storage.remove()
    #expect(!FileManager.default.fileExists(atPath: metaFile.path))
}

@Test func vaultStorageCachesKeyAcrossRepeatedSavesAndReadsAndInvalidatesOnClear() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-keycache-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let storage = VaultStorage(directory: directory)
    let account = Account(server: "https://vault.cache.test", id: UUID(), email: "cache@example.test", device: UUID())
    let settings = PasswordSettings(type: 0, iterations: 600_000)
    let snapshot = Snapshot(account: account, settings: settings, wrappedKey: "wrapped-cache-key", payload: Data("{\"ciphers\":[]}".utf8))
    let stored = StoredVault(snapshot: snapshot, refresh: "refresh")

    #expect(!storage.hasCachedKey)
    try storage.save(stored)
    #expect(storage.hasCachedKey)

    let start = ContinuousClock.now
    for _ in 0..<10 {
        try storage.save(stored)
        let meta = try storage.readMetadata()
        #expect(meta?.account == account)
    }
    let elapsed = start.duration(to: .now)
    #expect(elapsed < .seconds(2))
    #expect(storage.hasCachedKey)

    VaultStorage.clearKeyCache()
    #expect(!storage.hasCachedKey)

    let reloaded = try storage.readMetadata()
    #expect(reloaded?.account == account)
    #expect(storage.hasCachedKey)

    try storage.remove()
    #expect(!storage.hasCachedKey)
}

private final class DummyNativeMessagingDelegate: NativeMessagingVaultDelegate, @unchecked Sendable {
    func nativeMessagingStatus() async -> NativeMessagingStatus {
        NativeMessagingStatus(
            unlocked: false,
            phase: "locked",
            isLocalVault: false,
            touchIDEnrolled: false,
            pinEnrolled: false,
            pinLength: nil,
            vaultLabel: nil
        )
    }

    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch] { [] }
    func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> { .failure(.notFound) }
    func nativeMessagingSaveLogin(origin: URL, username: String, password: String, name: String?) async -> NativeMessagingSaveResult {
        NativeMessagingSaveResult(saved: false, itemId: nil, error: "denied")
    }
    func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async {}
}

private func connectUnixSocket(path: String) -> Int32 {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        raw.initializeMemory(as: UInt8.self, repeating: 0)
        for (i, b) in bytes.enumerated() where i < raw.count - 1 {
            raw[i] = b
        }
    }
    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    if rc != 0 {
        Darwin.close(fd)
        return -1
    }
    return fd
}

@Test func nativeMessagingServerEnforcesNDJSONCapAndNonBlockingBroadcast() async throws {
    let dir = URL(fileURLWithPath: "/tmp/clv-nm-\(UInt32.random(in: 100_000...999_999))", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let sockURL = dir.appendingPathComponent("nm.sock")
    let server = NativeMessagingServer(socketURL: sockURL)
    let delegate = DummyNativeMessagingDelegate()
    try server.start(delegate: delegate)
    defer { server.stop() }

    // 1. Oversized NDJSON stream without newline must close connection immediately after > 1 MiB.
    let abuserFD = connectUnixSocket(path: sockURL.path)
    #expect(abuserFD >= 0)
    defer { if abuserFD >= 0 { Darwin.close(abuserFD) } }
    var noSigPipe: Int32 = 1
    _ = setsockopt(abuserFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

    let chunk = Data(repeating: UInt8(ascii: "{"), count: 32_768)
    var totalSent = 0
    while totalSent <= 1_100_000 {
        let written = chunk.withUnsafeBytes { raw in
            Darwin.write(abuserFD, raw.baseAddress!, raw.count)
        }
        if written <= 0 { break }
        totalSent += written
    }

    var probeByte: UInt8 = 0
    var tv = timeval(tv_sec: 2, tv_usec: 0)
    _ = setsockopt(abuserFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    let readCount = Darwin.read(abuserFD, &probeByte, 1)
    #expect(readCount <= 0)

    // 2. Non-blocking broadcastStatus must never block caller even when a peer stops reading.
    let stalledFD = connectUnixSocket(path: sockURL.path)
    #expect(stalledFD >= 0)
    defer { if stalledFD >= 0 { Darwin.close(stalledFD) } }
    try await Task.sleep(for: .milliseconds(50))

    let status = NativeMessagingStatus(
        unlocked: true,
        phase: "open",
        isLocalVault: true,
        touchIDEnrolled: true,
        pinEnrolled: false,
        pinLength: nil,
        vaultLabel: String(repeating: "v", count: 2048)
    )
    let start = ContinuousClock.now
    for _ in 0..<100 {
        server.broadcastStatus(status)
    }
    let elapsed = start.duration(to: .now)
    #expect(elapsed < .milliseconds(500))
}
