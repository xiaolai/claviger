import CommonCrypto
import CryptoKit
import Foundation
import Security

public enum PINLength: Int, CaseIterable, Codable, Sendable, Identifiable {
    case four = 4
    case six = 6

    public var id: Int { rawValue }
    public var label: String { "\(rawValue) digits" }
}

public enum PINUnlockError: Error, Equatable, Sendable, LocalizedError {
    case invalidFormat
    case notEnrolled
    case wrongPIN(remaining: Int)
    case wipedAfterMaxAttempts
    case cryptoFailed

    public var errorDescription: String? {
        switch self {
        case .invalidFormat:
            return "Enter a valid numeric PIN."
        case .notEnrolled:
            return "PIN unlock is not enabled for this vault."
        case .wrongPIN(let remaining):
            return "Incorrect PIN. \(remaining) attempt\(remaining == 1 ? "" : "s") remaining."
        case .wipedAfterMaxAttempts:
            return "Too many incorrect PIN attempts. PIN unlock has been removed; use your master password."
        case .cryptoFailed:
            return "Could not process PIN unlock."
        }
    }
}

public struct PINEnvelope: Codable, Equatable, Sendable {
    public let salt: Data
    public let pinLength: Int
    public let ciphertext: Data
    public var failedAttempts: Int

    public init(salt: Data, pinLength: Int, ciphertext: Data, failedAttempts: Int = 0) {
        self.salt = salt
        self.pinLength = pinLength
        self.ciphertext = ciphertext
        self.failedAttempts = failedAttempts
    }
}

public enum PINUnlockCrypto {
    public static let maxFailedAttempts = 5
    public static let saltLength = 16
    public static let pbkdf2Iterations: UInt32 = 200_000

    public static func isValidPIN(_ pin: String, length: PINLength) -> Bool {
        pin.count == length.rawValue && pin.unicodeScalars.allSatisfy { CharacterSet.decimalDigits.contains($0) }
    }

    public static func filterDigits(_ raw: String, length: PINLength) -> String {
        String(raw.filter { $0.unicodeScalars.allSatisfy { CharacterSet.decimalDigits.contains($0) } }.prefix(length.rawValue))
    }

    public static func canSavePIN(pin: String, confirm: String, length: PINLength) -> Bool {
        isValidPIN(pin, length: length) && pin == confirm
    }

    public static func hasConfirmationMismatch(pin: String, confirm: String, length: PINLength) -> Bool {
        isValidPIN(pin, length: length) && isValidPIN(confirm, length: length) && pin != confirm
    }
}

public struct QuickAccessPINInputState: Sendable, Equatable {
    public var digits: String = ""

    public init(digits: String = "") {
        self.digits = digits
    }

    public func isReady(for length: PINLength) -> Bool {
        PINUnlockCrypto.isValidPIN(digits, length: length)
    }

    /// Sanitizes raw input to digits up to `length`. If complete and not pending,
    /// clears the buffer and returns the PIN to submit.
    public mutating func update(raw: String, length: PINLength, pending: Bool) -> String? {
        digits = PINUnlockCrypto.filterDigits(raw, length: length)
        guard !pending, PINUnlockCrypto.isValidPIN(digits, length: length) else {
            return nil
        }
        let candidate = digits
        digits = ""
        return candidate
    }

    public mutating func submitIfValid(length: PINLength, pending: Bool) -> String? {
        guard !pending, PINUnlockCrypto.isValidPIN(digits, length: length) else {
            return nil
        }
        let candidate = digits
        digits = ""
        return candidate
    }

    public mutating func reset() {
        digits = ""
    }
}

extension PINUnlockCrypto {

    public static func deriveKey(pin: String, salt: Data) throws -> SymmetricKey {
        let passwordBytes = Array(pin.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        defer {
            for idx in derived.indices { derived[idx] = 0 }
        }
        let status = salt.withUnsafeBytes { saltBuffer in
            CCKeyDerivationPBKDF(
                CCPBKDFAlgorithm(kCCPBKDF2),
                passwordBytes.map { CChar(bitPattern: $0) },
                passwordBytes.count,
                saltBuffer.bindMemory(to: UInt8.self).baseAddress,
                salt.count,
                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                pbkdf2Iterations,
                &derived,
                derived.count
            )
        }
        guard status == kCCSuccess else { throw PINUnlockError.cryptoFailed }
        return SymmetricKey(data: Data(derived))
    }

    public static func seal(secret: Data, pin: String, length: PINLength) throws -> PINEnvelope {
        guard isValidPIN(pin, length: length) else { throw PINUnlockError.invalidFormat }
        var salt = Data(count: saltLength)
        let rndStatus = salt.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, saltLength, buf.baseAddress!)
        }
        guard rndStatus == errSecSuccess else { throw PINUnlockError.cryptoFailed }
        let key = try deriveKey(pin: pin, salt: salt)
        guard let sealed = try? AES.GCM.seal(secret, using: key),
              let combined = sealed.combined else {
            throw PINUnlockError.cryptoFailed
        }
        return PINEnvelope(salt: salt, pinLength: length.rawValue, ciphertext: combined, failedAttempts: 0)
    }

    public static func open(envelope: inout PINEnvelope, pin: String) throws -> Data {
        guard envelope.failedAttempts < maxFailedAttempts else {
            throw PINUnlockError.wipedAfterMaxAttempts
        }
        guard let expectedLength = PINLength(rawValue: envelope.pinLength),
              isValidPIN(pin, length: expectedLength) else {
            throw PINUnlockError.invalidFormat
        }
        let key = try deriveKey(pin: pin, salt: envelope.salt)
        do {
            let box = try AES.GCM.SealedBox(combined: envelope.ciphertext)
            let plaintext = try AES.GCM.open(box, using: key)
            envelope.failedAttempts = 0
            return plaintext
        } catch {
            envelope.failedAttempts += 1
            if envelope.failedAttempts >= maxFailedAttempts {
                throw PINUnlockError.wipedAfterMaxAttempts
            }
            throw PINUnlockError.wrongPIN(remaining: maxFailedAttempts - envelope.failedAttempts)
        }
    }
}

public final class PINUnlockStore: @unchecked Sendable {
    public static let shared = PINUnlockStore()

    private let service: String
    private let inMemory: Bool
    private let lock = NSLock()
    private var memoryStore = [String: Data]()

    public init(service: String = "pro.claviger.pin-unlock", inMemory: Bool = false) {
        self.service = service
        self.inMemory = inMemory
    }

    public func isEnrolled(for accountKey: String) -> Bool {
        loadEnvelope(for: accountKey) != nil
    }

    public func pinLength(for accountKey: String) -> PINLength? {
        loadEnvelope(for: accountKey).flatMap { PINLength(rawValue: $0.pinLength) }
    }

    public func failedAttempts(for accountKey: String) -> Int {
        loadEnvelope(for: accountKey)?.failedAttempts ?? 0
    }

    public func enroll(secret: Data, pin: String, length: PINLength, accountKey: String) throws {
        let envelope = try PINUnlockCrypto.seal(secret: secret, pin: pin, length: length)
        try saveEnvelope(envelope, for: accountKey)
    }

    public func unlock(pin: String, accountKey: String) throws -> Data {
        guard var envelope = loadEnvelope(for: accountKey) else {
            throw PINUnlockError.notEnrolled
        }
        do {
            let plaintext = try PINUnlockCrypto.open(envelope: &envelope, pin: pin)
            try? saveEnvelope(envelope, for: accountKey)
            return plaintext
        } catch PINUnlockError.wipedAfterMaxAttempts {
            remove(for: accountKey)
            throw PINUnlockError.wipedAfterMaxAttempts
        } catch let error as PINUnlockError {
            if case .wrongPIN = error {
                try? saveEnvelope(envelope, for: accountKey)
            }
            throw error
        }
    }

    public func remove(for accountKey: String) {
        if inMemory {
            lock.lock()
            memoryStore.removeValue(forKey: accountKey)
            lock.unlock()
            return
        }
        let query = keychainQuery(for: accountKey)
        SecItemDelete(query as CFDictionary)
    }

    private func loadEnvelope(for accountKey: String) -> PINEnvelope? {
        let data: Data?
        if inMemory {
            lock.lock()
            data = memoryStore[accountKey]
            lock.unlock()
        } else {
            var query = keychainQuery(for: accountKey)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            data = (status == errSecSuccess) ? (result as? Data) : nil
        }
        guard let data else { return nil }
        return try? JSONDecoder().decode(PINEnvelope.self, from: data)
    }

    private func saveEnvelope(_ envelope: PINEnvelope, for accountKey: String) throws {
        let encoded = try JSONEncoder().encode(envelope)
        if inMemory {
            lock.lock()
            memoryStore[accountKey] = encoded
            lock.unlock()
            return
        }
        var query = keychainQuery(for: accountKey)
        SecItemDelete(query as CFDictionary)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecValueData as String] = encoded
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else {
            throw PINUnlockError.cryptoFailed
        }
    }

    private func keychainQuery(for accountKey: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey,
            kSecAttrSynchronizable as String: false
        ]
        #if os(iOS)
        if let group = VaultStorage.resolvedSharedKeychainAccessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        #elseif os(macOS)
        if VaultStorage.hasDataProtectionEntitlement {
            query[kSecUseDataProtectionKeychain as String] = true
            if let group = VaultStorage.resolvedSharedKeychainAccessGroup {
                query[kSecAttrAccessGroup as String] = group
            }
        }
        #endif
        return query
    }
}
