import CClavigerSDK
import Foundation

public enum SSHKeyAlgorithm: String, CaseIterable, Identifiable, Sendable {
    case ed25519 = "ed25519"
    case ecdsaP256 = "ecdsa-p256"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .ed25519: "Ed25519"
        case .ecdsaP256: "ECDSA P-256"
        }
    }
}

public struct GeneratedSSHKey: Codable, Equatable, Sendable {
    public let keyType: String
    public let privateKey: String
    public let publicKey: String
    public let keyFingerprint: String
    public let comment: String

    public init(keyType: String, privateKey: String, publicKey: String, keyFingerprint: String, comment: String) {
        self.keyType = keyType
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
        self.comment = comment
    }
}

public struct InspectedSSHKey: Codable, Equatable, Sendable {
    public let keyType: String
    public let publicKey: String
    public let keyFingerprint: String
    public let comment: String
    public let encrypted: Bool

    public init(keyType: String, publicKey: String, keyFingerprint: String, comment: String, encrypted: Bool) {
        self.keyType = keyType
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
        self.comment = comment
        self.encrypted = encrypted
    }
}

public enum SSHKeySupportError: Error, LocalizedError, Equatable, Sendable {
    case invalidInput
    case nativeError(String)
    case encryptedKeyUnsupported

    public var errorDescription: String? {
        switch self {
        case .invalidInput:
            "Invalid SSH key input."
        case .nativeError(let message):
            message
        case .encryptedKeyUnsupported:
            "Encrypted OpenSSH private keys must be decrypted before importing."
        }
    }
}

public enum SSHKeySupport {
    private struct KeygenEnvelope: Decodable {
        let result: GeneratedSSHKey?
        let error: String?
        let message: String?
    }

    private struct InspectEnvelope: Decodable {
        let result: InspectedSSHKey?
        let error: String?
        let message: String?
    }

    public static func generate(algorithm: SSHKeyAlgorithm = .ed25519, comment: String = "") throws -> GeneratedSSHKey {
        let reqObj: [String: String] = ["keyType": algorithm.rawValue, "comment": comment]
        let reqData = try JSONSerialization.data(withJSONObject: reqObj)
        var outLen: Int = 0
        let rawPtr: UnsafeMutablePointer<UInt8>? = reqData.withUnsafeBytes { buf in
            claviger_ssh_keygen_json(buf.bindMemory(to: UInt8.self).baseAddress, buf.count, &outLen)
        }
        guard let rawPtr, outLen > 0 else {
            throw SSHKeySupportError.nativeError("SSH key generation failed.")
        }
        defer { claviger_sdk_release(rawPtr, outLen) }
        let outData = Data(bytes: rawPtr, count: outLen)
        let envelope = try JSONDecoder().decode(KeygenEnvelope.self, from: outData)
        if let result = envelope.result {
            return result
        }
        throw SSHKeySupportError.nativeError(envelope.message ?? envelope.error ?? "SSH key generation failed.")
    }

    public static func inspect(_ keyText: String) throws -> InspectedSSHKey {
        let trimmed = keyText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let bytes = trimmed.data(using: .utf8) else {
            throw SSHKeySupportError.invalidInput
        }
        var outLen: Int = 0
        let rawPtr: UnsafeMutablePointer<UInt8>? = bytes.withUnsafeBytes { buf in
            claviger_ssh_inspect_json(buf.bindMemory(to: UInt8.self).baseAddress, buf.count, &outLen)
        }
        guard let rawPtr, outLen > 0 else {
            throw SSHKeySupportError.nativeError("Could not parse OpenSSH key.")
        }
        defer { claviger_sdk_release(rawPtr, outLen) }
        let outData = Data(bytes: rawPtr, count: outLen)
        let envelope = try JSONDecoder().decode(InspectEnvelope.self, from: outData)
        if let result = envelope.result {
            return result
        }
        if envelope.error == "encrypted_key" {
            throw SSHKeySupportError.encryptedKeyUnsupported
        }
        throw SSHKeySupportError.nativeError(envelope.message ?? envelope.error ?? "Could not inspect SSH key.")
    }

    public static var defaultAgentSocketPath: String {
        if let env = ProcessInfo.processInfo.environment["CLAVIGER_SSH_AUTH_SOCK"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !env.isEmpty {
            return env
        }
        #if os(macOS)
        #if CLAVIGER_APP_STORE
        if let container = ClavigerAppGroup.macOSContainerURL() {
            return container.appendingPathComponent("agent.sock", isDirectory: false).path
        }
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("agent.sock", isDirectory: false).path
        #else
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".claviger/agent.sock").path
        #endif
        #else
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("agent.sock", isDirectory: false).path
        #endif
    }

    public static var shellExportSnippet: String {
        "export SSH_AUTH_SOCK=\"$HOME/.claviger/agent.sock\""
    }

    public static func isAgentSocketActive(at path: String = defaultAgentSocketPath) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFSOCK
    }
}
