import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

struct StoredVault: Codable, Sendable {
    let snapshot: Snapshot
    let refresh: String?
    var touchIDEnrollment: UUID? = nil
}

#if os(macOS) || os(iOS)
final class VaultTouchIDPrompt: @unchecked Sendable {
    // LAContext also supports invalidating an evaluation from another thread.
    let context = LAContext()

    init() {
        context.localizedReason = "Unlock your Claviger vault"
        context.localizedFallbackTitle = ""
    }

    func cancel() { context.invalidate() }
}
#endif

final class VaultStoreOwner: Sendable {
    private let descriptor: Int32

    init(_ file: URL) throws {
        let descriptor = open(file.path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else { throw PilotError.storage }
        if flock(descriptor, LOCK_EX | LOCK_NB) != 0 {
            let code = errno
            close(descriptor)
            throw code == EWOULDBLOCK ? PilotError.storeInUse : PilotError.storage
        }
        self.descriptor = descriptor
    }

    deinit { close(descriptor) }
}

struct VaultStorage: Sendable {
    let directory: URL
    private let keychainAccount: String
    private let legacyKeychainAccount: String?
    #if os(iOS)
    private let usesSharedKeychainGroup: Bool
    #endif
    private let service: String

    init(directory: URL) {
        self.directory = directory.standardizedFileURL
        let path = self.directory.path
        #if os(iOS)
        // Foundation can switch from /private/var to /var after the directory exists.
        let canonical = Self.canonicalPath(path)
        keychainAccount = Self.pathBinding(canonical)
        legacyKeychainAccount = canonical.hasPrefix("/var/") ? Self.pathBinding("/private" + canonical) : nil
        if let sharedRoot = CredentialProviderRequest.sharedStateDirectory()?.standardizedFileURL {
            let sharedCanonical = Self.canonicalPath(sharedRoot.path)
            usesSharedKeychainGroup = canonical == sharedCanonical || canonical.hasPrefix(sharedCanonical + "/")
        } else {
            usesSharedKeychainGroup = false
        }
        #else
        keychainAccount = Self.pathBinding(path)
        legacyKeychainAccount = nil
        #endif
        #if CLAVIGER_FIXTURE_BUILD
        service = "pro.claviger.fixture.offline-vault"
        #else
        service = "pro.claviger.macos.offline-vault"
        #endif
    }

    #if os(iOS)
    private static func canonicalPath(_ path: String) -> String {
        path.hasPrefix("/private/var/") ? String(path.dropFirst("/private".count)) : path
    }

    static func migrateLegacyState(from legacy: URL, to shared: URL) {
        let fm = FileManager.default
        let marker = shared.appendingPathComponent("migrated.v1")
        guard !fm.fileExists(atPath: marker.path) else { return }
        guard fm.fileExists(atPath: legacy.path) else { return }
        let sharedStorage = VaultStorage(directory: shared)
        guard let owner = try? sharedStorage.acquireOwner() else { return }
        defer { _ = owner }
        guard !fm.fileExists(atPath: marker.path) else { return }
        let legacyStorage = VaultStorage(directory: legacy)
        let legacySnapshot = legacy.appendingPathComponent("snapshot.v1.sealed")
        let legacyRevocation = legacy.appendingPathComponent("snapshot.revoked")
        let sharedSnapshot = shared.appendingPathComponent("snapshot.v1.sealed")
        let sharedRevocation = shared.appendingPathComponent("snapshot.revoked")
        do {
            let legacyIsRevoked = fm.fileExists(atPath: legacyRevocation.path)
            if legacyIsRevoked,
               !fm.fileExists(atPath: sharedSnapshot.path),
               !fm.fileExists(atPath: sharedRevocation.path) {
                try Data().write(to: sharedRevocation, options: .atomic)
            }
            var journalAccount: Account?
            if !fm.fileExists(atPath: sharedRevocation.path) {
                if fm.fileExists(atPath: sharedSnapshot.path) {
                    // Verify shared snapshot is readable before deleting legacy.
                    guard let verified = try sharedStorage.read() else { return }
                    if fm.fileExists(atPath: legacySnapshot.path) {
                        guard let legacyVault = try legacyStorage.read() else { return }
                        let sameState = verified.snapshot.account == legacyVault.snapshot.account &&
                            verified.snapshot.wrappedKey == legacyVault.snapshot.wrappedKey &&
                            verified.snapshot.lastSync == legacyVault.snapshot.lastSync &&
                            verified.snapshot.payload == legacyVault.snapshot.payload &&
                            verified.refresh == legacyVault.refresh
                        if !sameState {
                            // Preserve differing legacy state without deleting it.
                            return
                        }
                        if legacyVault.touchIDEnrollment != nil {
                            guard legacyStorage.removeTouchID(from: legacyVault) else {
                                throw PilotError.storage
                            }
                        }
                    }
                    journalAccount = verified.snapshot.account
                } else if fm.fileExists(atPath: legacySnapshot.path) {
                    guard var vault = try legacyStorage.read() else { return }
                    let hadLegacyTouchID = vault.touchIDEnrollment != nil
                    let originalLegacyVault = vault
                    vault.touchIDEnrollment = nil
                    try sharedStorage.save(vault)
                    guard let verified = try sharedStorage.read() else { return }
                    if hadLegacyTouchID {
                        guard legacyStorage.removeTouchID(from: originalLegacyVault) else {
                            throw PilotError.storage
                        }
                    }
                    journalAccount = verified.snapshot.account
                }
            }
            let entries = try fm.contentsOfDirectory(at: legacy, includingPropertiesForKeys: nil)
            let isRevoked = fm.fileExists(atPath: sharedRevocation.path) || legacyIsRevoked
            for entry in entries {
                let name = entry.lastPathComponent
                if name == "owner.lock" || name == "snapshot.v1.sealed" || name == "snapshot.revoked" || name == "migrated.v1" {
                    continue
                }
                if name == "local-vault.bookmark" && isRevoked {
                    continue
                }
                let destination = shared.appendingPathComponent(name)
                if !fm.fileExists(atPath: destination.path) {
                    try fm.copyItem(at: entry, to: destination)
                }
                if name.hasSuffix(".create-journal") || name.contains("create-journal") {
                    let sourceBytes = try Data(contentsOf: entry)
                    let copiedBytes = try Data(contentsOf: destination)
                    guard copiedBytes == sourceBytes else { throw PilotError.storage }
                }
            }
            if let journalAccount {
                try sharedStorage.rebindCreateJournalKey(from: legacyStorage, account: journalAccount)
            }
            try legacyStorage.remove()
            let legacyBookmark = legacy.appendingPathComponent("local-vault.bookmark")
            if fm.fileExists(atPath: legacyBookmark.path) {
                try fm.removeItem(at: legacyBookmark)
            }
            try Data().write(to: marker, options: .atomic)
        } catch {
            // Propagate failure by aborting migration without removing legacy or writing marker,
            // so a subsequent launch can retry cleanly.
            return
        }
    }

    private func rebindCreateJournalKey(from legacyStorage: VaultStorage, account: Account) throws {
        let identity = Data("\(account.server)\n\(account.id.uuidString)".utf8)
        let scope = SHA256.hash(data: identity).map { String(format: "%02x", $0) }.joined()
        var legacyQuery = legacyStorage.keychainQuery
        legacyQuery[kSecAttrService as String] = legacyStorage.service + ".create-journal"
        legacyQuery[kSecAttrAccount as String] = legacyStorage.keychainAccount + "." + scope

        var sharedQuery = keychainQuery
        sharedQuery[kSecAttrService as String] = service + ".create-journal"
        sharedQuery[kSecAttrAccount as String] = keychainAccount + "." + scope

        let destinationJournal = CreateJournal(directory: directory, account: account)
        guard let legacyKey = try legacyStorage.readKey(legacyQuery) else {
            if try destinationJournal.needsKeyValidation() {
                guard let sharedKey = try readKey(sharedQuery) else { throw PilotError.storage }
                try destinationJournal.validateKey(sharedKey)
            }
            return
        }
        let legacyKeyBytes = legacyKey.withUnsafeBytes { Data($0) }

        if try readKey(sharedQuery) == nil {
            var addQuery = sharedQuery
            addQuery[kSecValueData as String] = legacyKeyBytes
            addQuery[kSecAttrSynchronizable as String] = false
            let status = SecItemAdd(addQuery as CFDictionary, nil)
            guard status == errSecSuccess || status == errSecDuplicateItem else { throw PilotError.storage }
        }
        guard let verifiedKey = try readKey(sharedQuery),
              verifiedKey.withUnsafeBytes({ Data($0) }) == legacyKeyBytes else {
            throw PilotError.storage
        }
        if try destinationJournal.needsKeyValidation() {
            try destinationJournal.validateKey(verifiedKey)
        }
        let deleteStatus = SecItemDelete(legacyQuery as CFDictionary)
        guard deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound else { throw PilotError.storage }
    }
    #endif

    private static func pathBinding(_ path: String) -> String {
        SHA256.hash(data: Data(path.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    func acquireOwner() throws -> VaultStoreOwner {
        try prepareDirectory()
        return try VaultStoreOwner(directory.appendingPathComponent("owner.lock"))
    }

    private var file: URL { directory.appendingPathComponent("snapshot.v1.sealed") }
    private var revocation: URL { directory.appendingPathComponent("snapshot.revoked") }
    private var keychainQuery: [String: Any] { keychainQuery(for: keychainAccount) }

    #if os(iOS)
    private static let sharedKeychainAccessGroup: String? = {
        let probeService = "pro.claviger.ios.access-group-probe"
        let probeAccount = "prefix"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: probeService,
            kSecAttrAccount as String: probeAccount,
            kSecReturnAttributes as String: true,
        ]
        var item: CFTypeRef?
        var status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = Data()
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, &item)
            if status == errSecSuccess {
                SecItemDelete([
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: probeService,
                    kSecAttrAccount as String: probeAccount,
                ] as CFDictionary)
            }
        }
        if status == errSecSuccess,
           let attrs = item as? [String: Any],
           let group = attrs[kSecAttrAccessGroup as String] as? String,
           let dot = group.firstIndex(of: ".") {
            let prefix = String(group[...dot])
            return prefix + CredentialProviderRequest.appGroupIdentifier
        }
        return nil
    }()
    #endif

    private func keychainQuery(for account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        #if os(iOS)
        if usesSharedKeychainGroup, let group = Self.sharedKeychainAccessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        #endif
        return query
    }

    private var snapshotBindings: [String] {
        [keychainAccount] + (legacyKeychainAccount.map { [$0] } ?? [])
    }

    #if os(macOS) || os(iOS)
    private static var hasDataProtectionEntitlement: Bool {
        #if os(macOS)
        guard let task = SecTaskCreateFromSelf(nil), let bundle = Bundle.main.bundleIdentifier,
              let identifier = SecTaskCopyValueForEntitlement(task, "com.apple.application-identifier" as CFString, nil) as? String,
              identifier.hasSuffix("." + bundle) else { return false }
        return true
        #else
        return true
        #endif
    }

    static func supportsTouchID() -> Bool {
        let context = LAContext()
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) {
            #if os(macOS)
            return context.biometryType == .touchID
            #else
            return context.biometryType == .faceID || context.biometryType == .touchID
            #endif
        }
        return context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    }

    func touchIDBinding(for snapshot: Snapshot, enrollment: UUID) -> String {
        let fields = [keychainAccount, snapshot.account.server, snapshot.account.id.uuidString,
                      snapshot.account.email, snapshot.account.device.uuidString, snapshot.wrappedKey,
                      enrollment.uuidString]
        return SHA256.hash(data: Data(fields.joined(separator: "\n").utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    private func touchIDQuery(_ snapshot: Snapshot, enrollment: UUID) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service + ".touch-id",
            kSecAttrAccount as String: touchIDBinding(for: snapshot, enrollment: enrollment),
            kSecAttrSynchronizable as String: false
        ]
        if Self.hasDataProtectionEntitlement {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    private func touchIDEnvelopeQuery(_ snapshot: Snapshot, enrollment: UUID) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service + ".touch-id.envelope",
            kSecAttrAccount as String: touchIDBinding(for: snapshot, enrollment: enrollment),
            kSecAttrSynchronizable as String: false
        ]
        if Self.hasDataProtectionEntitlement {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    private func touchIDKeyfileQuery(_ snapshot: Snapshot, enrollment: UUID) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service + ".touch-id.keyfile",
            kSecAttrAccount as String: touchIDBinding(for: snapshot, enrollment: enrollment),
            kSecAttrSynchronizable as String: false
        ]
        if Self.hasDataProtectionEntitlement {
            q[kSecUseDataProtectionKeychain as String] = true
        }
        return q
    }

    func enrollTouchID(_ key: LocalVaultKey, envelopeKey: SymmetricKey? = nil, keyfileData: Data? = nil, snapshot: Snapshot, enrollment: UUID) throws {
        guard Self.supportsTouchID() else { throw PilotError.touchIDUnavailable }
        let useDP = Self.hasDataProtectionEntitlement
        let access: SecAccessControl? = useDP
            ? SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil)
            : nil
        if useDP && access == nil { throw PilotError.touchIDUnavailable }

        try key.withProtectedBytes { bytes in
            var query = touchIDQuery(snapshot, enrollment: enrollment)
            SecItemDelete(query as CFDictionary)
            if let access {
                let context = LAContext()
                context.interactionNotAllowed = true
                query[kSecUseAuthenticationContext as String] = context
                query[kSecAttrAccessControl as String] = access
            } else {
                query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            }
            query[kSecValueData as String] = bytes
            guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else { throw PilotError.touchIDUnavailable }
        }
        if let envelopeKey {
            var envBytes = envelopeKey.withUnsafeBytes { Data($0) }
            defer { envBytes.resetBytes(in: envBytes.indices) }
            var envQuery = touchIDEnvelopeQuery(snapshot, enrollment: enrollment)
            SecItemDelete(envQuery as CFDictionary)
            if let access {
                let context = LAContext()
                context.interactionNotAllowed = true
                envQuery[kSecUseAuthenticationContext as String] = context
                envQuery[kSecAttrAccessControl as String] = access
            } else {
                envQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            }
            envQuery[kSecValueData as String] = envBytes
            guard SecItemAdd(envQuery as CFDictionary, nil) == errSecSuccess else {
                let cleanup = touchIDQuery(snapshot, enrollment: enrollment)
                SecItemDelete(cleanup as CFDictionary)
                throw PilotError.touchIDUnavailable
            }
        }
        if var keyfileBytes = keyfileData {
            defer { keyfileBytes.resetBytes(in: keyfileBytes.indices) }
            var kfQuery = touchIDKeyfileQuery(snapshot, enrollment: enrollment)
            SecItemDelete(kfQuery as CFDictionary)
            if let access {
                let context = LAContext()
                context.interactionNotAllowed = true
                kfQuery[kSecUseAuthenticationContext as String] = context
                kfQuery[kSecAttrAccessControl as String] = access
            } else {
                kfQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            }
            kfQuery[kSecValueData as String] = keyfileBytes
            guard SecItemAdd(kfQuery as CFDictionary, nil) == errSecSuccess else {
                SecItemDelete(touchIDQuery(snapshot, enrollment: enrollment) as CFDictionary)
                SecItemDelete(touchIDEnvelopeQuery(snapshot, enrollment: enrollment) as CFDictionary)
                throw PilotError.touchIDUnavailable
            }
        }
    }

    func unlockTouchID(snapshot: Snapshot, enrollment: UUID, prompt: VaultTouchIDPrompt) async throws -> LocalVaultKey {
        if !Self.hasDataProtectionEntitlement {
            guard !prompt.context.interactionNotAllowed else { throw PilotError.touchIDUnavailable }
            let policy: LAPolicy = prompt.context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                ? .deviceOwnerAuthenticationWithBiometrics
                : .deviceOwnerAuthentication
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    prompt.context.evaluatePolicy(policy, localizedReason: "Unlock your Claviger vault") { ok, _ in
                        if ok {
                            continuation.resume()
                        } else {
                            continuation.resume(throwing: PilotError.touchIDUnavailable)
                        }
                    }
                }
            } onCancel: {
                prompt.context.invalidate()
            }
        }
        var query = touchIDQuery(snapshot, enrollment: enrollment)
        if Self.hasDataProtectionEntitlement {
            query[kSecUseAuthenticationContext as String] = prompt.context
        }
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              var bytes = result as? Data else { throw PilotError.touchIDUnavailable }
        result = nil
        defer { bytes.resetBytes(in: bytes.indices) }
        return try LocalVaultKey(protectedBytes: bytes)
    }

    func unlockTouchIDEnvelope(snapshot: Snapshot, enrollment: UUID, prompt: VaultTouchIDPrompt) -> SymmetricKey? {
        var query = touchIDEnvelopeQuery(snapshot, enrollment: enrollment)
        if Self.hasDataProtectionEntitlement {
            query[kSecUseAuthenticationContext as String] = prompt.context
        }
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              var bytes = result as? Data, bytes.count == 32 else { return nil }
        result = nil
        defer { bytes.resetBytes(in: bytes.indices) }
        return SymmetricKey(data: bytes)
    }

    func unlockTouchIDKeyfile(snapshot: Snapshot, enrollment: UUID, prompt: VaultTouchIDPrompt) -> Data? {
        var query = touchIDKeyfileQuery(snapshot, enrollment: enrollment)
        if Self.hasDataProtectionEntitlement {
            query[kSecUseAuthenticationContext as String] = prompt.context
        }
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let bytes = result as? Data, !bytes.isEmpty else { return nil }
        return bytes
    }

    @discardableResult
    func removeTouchID(from stored: StoredVault?) -> Bool {
        guard let stored, let enrollment = stored.touchIDEnrollment else { return true }
        var query = touchIDQuery(stored.snapshot, enrollment: enrollment)
        var envQuery = touchIDEnvelopeQuery(stored.snapshot, enrollment: enrollment)
        var kfQuery = touchIDKeyfileQuery(stored.snapshot, enrollment: enrollment)
        if Self.hasDataProtectionEntitlement {
            let context = LAContext()
            context.interactionNotAllowed = true
            query[kSecUseAuthenticationContext as String] = context
            envQuery[kSecUseAuthenticationContext as String] = context
            kfQuery[kSecUseAuthenticationContext as String] = context
        }
        let result = SecItemDelete(query as CFDictionary)
        let envResult = SecItemDelete(envQuery as CFDictionary)
        let kfResult = SecItemDelete(kfQuery as CFDictionary)
        return (result == errSecSuccess || result == errSecItemNotFound) &&
            (envResult == errSecSuccess || envResult == errSecItemNotFound) &&
            (kfResult == errSecSuccess || kfResult == errSecItemNotFound)
    }
    #endif

    func read() throws -> StoredVault? {
        guard !FileManager.default.fileExists(atPath: revocation.path),
              FileManager.default.fileExists(atPath: file.path) else { return nil }
        var foundKey = false
        for binding in snapshotBindings {
            guard let key = try readKey(keychainQuery(for: binding)) else { continue }
            foundKey = true
            do {
                let sealed = try AES.GCM.SealedBox(combined: Data(contentsOf: file))
                let plain = try AES.GCM.open(sealed, using: key, authenticating: Data(binding.utf8))
                let stored = try JSONDecoder().decode(StoredVault.self, from: plain)
                try stored.snapshot.validate()
                return stored
            } catch {
                continue
            }
        }
        guard !foundKey else { throw PilotError.invalidSnapshot }
        #if !os(iOS)
        try FileManager.default.removeItem(at: file)
        #endif
        return nil
    }

    func save(_ vault: StoredVault) throws {
        try save(vault, binding: keychainAccount)
    }

    #if CLAVIGER_DEVICE_FIXTURE_BUILD
    func writeLegacyFixtureSnapshot() throws {
        guard let legacyKeychainAccount, let vault = try read() else { throw PilotError.storage }
        try save(vault, binding: legacyKeychainAccount)
    }
    #endif

    private func save(_ vault: StoredVault, binding: String) throws {
        try prepareDirectory()
        let query = keychainQuery(for: binding)
        let key = try readKey(query) ?? createKey(query)
        let plain = try JSONEncoder().encode(vault)
        let sealed = try AES.GCM.seal(plain, using: key, authenticating: Data(binding.utf8))
        guard let encoded = sealed.combined else { throw PilotError.storage }
        var staged = directory.appendingPathComponent("snapshot-staging-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: staged) }
        #if os(iOS)
        try encoded.write(to: staged, options: [.atomic, .completeFileProtection])
        #else
        try encoded.write(to: staged, options: .atomic)
        #endif
        var resources = URLResourceValues()
        resources.isExcludedFromBackup = true
        try staged.setResourceValues(resources)
        guard rename(staged.path, file.path) == 0 else { throw PilotError.storage }
        if FileManager.default.fileExists(atPath: revocation.path) {
            try FileManager.default.removeItem(at: revocation)
        }
    }

    func remove() throws {
        // Refuse a prior cache on restart (and prevent legacy migration revival) even when shared is empty.
        try prepareDirectory()
        try Data().write(to: revocation, options: .atomic)
        // Delete the key before the ciphertext so interrupted cleanup cannot leave an unlockable cache.
        let statuses = snapshotBindings.map { SecItemDelete(keychainQuery(for: $0) as CFDictionary) }
        if FileManager.default.fileExists(atPath: file.path) {
            try FileManager.default.removeItem(at: file)
        }
        guard statuses.allSatisfy({ $0 == errSecSuccess || $0 == errSecItemNotFound }) else {
            throw PilotError.storage
        }
    }

    func deviceIdentifier() throws -> UUID {
        let location = directory.appendingPathComponent("installation-id")
        if let data = try? Data(contentsOf: location), let device = UUID(uuidString: String(decoding: data, as: UTF8.self)) {
            return device
        }
        try prepareDirectory()
        let device = UUID()
        try Data(device.uuidString.utf8).write(to: location, options: .atomic)
        return device
    }

    private var localBookmarkFile: URL {
        directory.appendingPathComponent("local-vault.bookmark")
    }

    func saveLocalVaultBookmark(for url: URL) throws {
        try prepareDirectory()
        #if os(macOS)
        let bookmark = try url.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil)
        #else
        let bookmark = try url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil)
        #endif
        try bookmark.write(to: localBookmarkFile, options: .atomic)
    }

    func resolveLocalVaultBookmark() -> URL? {
        guard !FileManager.default.fileExists(atPath: revocation.path) else { return nil }
        guard let data = try? Data(contentsOf: localBookmarkFile) else { return nil }
        var stale = false
        #if os(macOS)
        guard let url = try? URL(resolvingBookmarkData: data, options: .withSecurityScope,
                                 relativeTo: nil, bookmarkDataIsStale: &stale) else { return nil }
        #else
        guard let url = try? URL(resolvingBookmarkData: data, options: [],
                                 relativeTo: nil, bookmarkDataIsStale: &stale) else { return nil }
        #endif
        if stale {
            try? saveLocalVaultBookmark(for: url)
        }
        return url
    }

    func removeLocalVaultBookmark() {
        try? FileManager.default.removeItem(at: localBookmarkFile)
    }

    private func prepareDirectory() throws {
        let manager = FileManager.default
        try manager.createDirectory(at: directory, withIntermediateDirectories: true,
                                    attributes: [.posixPermissions: 0o700])
        #if os(iOS)
        let attributes: [FileAttributeKey: Any] = [
            .posixPermissions: 0o700, .protectionKey: FileProtectionType.complete,
        ]
        #else
        let attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #endif
        try manager.setAttributes(attributes, ofItemAtPath: directory.path)
        var location = directory
        var resources = URLResourceValues()
        resources.isExcludedFromBackup = true
        try location.setResourceValues(resources)
    }

    func createJournalKey(account: Account, existingRequired: Bool) throws -> SymmetricKey {
        var query = keychainQuery
        let identity = Data("\(account.server)\n\(account.id.uuidString)".utf8)
        let scope = SHA256.hash(data: identity).map { String(format: "%02x", $0) }.joined()
        query[kSecAttrService as String] = service + ".create-journal"
        query[kSecAttrAccount as String] = keychainAccount + "." + scope
        if let key = try readKey(query) { return key }
        guard !existingRequired else { throw PilotError.createHistoryUnavailable }
        return try createKey(query)
    }

    private func readKey(_ baseQuery: [String: Any]? = nil) throws -> SymmetricKey? {
        var query = baseQuery ?? keychainQuery
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var raw: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &raw)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = raw as? Data, data.count == 32 else { throw PilotError.storage }
        return SymmetricKey(data: data)
    }

    private func createKey(_ baseQuery: [String: Any]? = nil) throws -> SymmetricKey {
        let key = SymmetricKey(size: .bits256)
        var query = baseQuery ?? keychainQuery
        query[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        query[kSecAttrSynchronizable as String] = false
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem, let existing = try readKey(baseQuery) { return existing }
        guard status == errSecSuccess else { throw PilotError.storage }
        return key
    }
}
