import CClavigerSDK
import CryptoKit
import Darwin
import Foundation
import os

public enum AttachmentWriteState: Equatable, Sendable {
    case unavailable, available, pending, discardOnly
}

public enum AttachmentChange: Sendable {
    case upload(URL)
    case remove(String)
    case retry
}

struct AttachmentMutationRequest: Codable, Sendable {
    let revision: String
    let encryptedByKeyId: String?
    let operation: String

    enum CodingKeys: String, CodingKey { case revision, encryptedByKeyId, operation }

    func encode(to encoder: Encoder) throws {
        var object = encoder.container(keyedBy: CodingKeys.self)
        try object.encode(revision, forKey: .revision)
        try object.encode(encryptedByKeyId, forKey: .encryptedByKeyId)
        try object.encode(operation, forKey: .operation)
    }
}

struct AttachmentUploadMetadata: Codable, Sendable {
    let fileName: String
    let key: String
    let sha256: String
}

struct AttachmentUpload: Sendable {
    let metadata: AttachmentUploadMetadata
    let bytes: Data
    let request: AttachmentMutationRequest

    func multipart() throws -> (boundary: String, body: Data) {
        guard (65...VaultAttachment.maximumSize).contains(bytes.count), bytes.first == 2,
              AttachmentWriteEncoding.digest(bytes) == metadata.sha256 else { throw PilotError.attachmentIntegrity }
        struct FormMetadata: Encodable {
            let fileName: String
            let key: String
            let sha256: String
            let request: AttachmentMutationRequest
        }
        let encoded = try JSONEncoder().encode(FormMetadata(fileName: metadata.fileName, key: metadata.key,
                                                            sha256: metadata.sha256, request: request))
        guard encoded.count < 4096 else { throw PilotError.attachmentIntegrity }
        let boundary = "Claviger-" + UUID().uuidString
        var body = Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n".utf8)
        body.append(encoded)
        body.append(Data("\r\n--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"sealed.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".utf8))
        body.append(bytes)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        return (boundary, body)
    }
}

struct StandardAttachmentInit: Encodable, Sendable {
    let key: String
    let fileName: String
    let fileSize: Int

    static func parseAttachmentID(from data: Data) -> String? {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = (object["attachmentId"] ?? object["AttachmentId"]) as? String,
              VaultAttachment.validID(id) else {
            return nil
        }
        return id
    }
}

struct StandardAttachmentData: Sendable {
    let fileName: String
    let bytes: Data

    func multipart() -> (boundary: String, body: Data) {
        let boundary = "Claviger-" + UUID().uuidString
        let safeFileName = fileName.replacingOccurrences(of: "\"", with: "_")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
        var body = Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(safeFileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n".utf8)
        body.append(bytes)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        return (boundary, body)
    }
}

struct AttachmentMutationReceipt: Sendable {
    struct Cipher: Decodable, Sendable {
        let id: UUID
        let type: Int?
        let key: String?
        let edit: Bool?
        let viewPassword: Bool?
        let organizationId: UUID?
        let archivedDate: String?
        let deletedDate: String?
        let attachments: [AttachmentRecord]?

        var eligible: Bool {
            type.map { (1...5).contains($0) } == true && edit == true && viewPassword == true
                && organizationId == nil && archivedDate == nil && deletedDate == nil
        }
    }

    private struct Wire: Decodable {
        let revision: String
        let userKeyId: String?
        let attachmentId: String?
        let cipher: Cipher
    }

    let revision: String
    let attachmentID: String?
    let cipher: Cipher
    let record: Data

    init(_ bytes: Data, item: UUID, keyID: String?) throws {
        let wire = try JSONDecoder().decode(Wire.self, from: bytes)
        guard wire.cipher.id == item, wire.cipher.eligible, wire.userKeyId == keyID,
              AttachmentWriteEncoding.revision(wire.revision), let attachments = wire.cipher.attachments,
              attachments.allSatisfy({ VaultAttachment.validID($0.id) }),
              Set(attachments.map(\.id)).count == attachments.count,
              let root = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              let cipher = root["cipher"] as? [String: Any] else { throw PilotError.attachmentIntegrity }
        self.revision = wire.revision
        self.attachmentID = wire.attachmentId
        self.cipher = wire.cipher
        // The crypto adapter needs key and permission fields. Leave the potentially large list out.
        self.record = try JSONSerialization.data(withJSONObject: cipher.filter { $0.key != "attachments" })
    }
}

extension Snapshot {
    func attachmentWriteCipher(_ id: UUID) throws -> AttachmentMutationReceipt.Cipher {
        guard let root = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
              let rawCiphers = (root["ciphers"] as? [[String: Any]]) ?? (root["Ciphers"] as? [[String: Any]]) else {
            throw PilotError.invalidSnapshot
        }
        let target = id.uuidString.lowercased()
        let matching = rawCiphers.filter { (($0["id"] as? String) ?? ($0["Id"] as? String))?.lowercased() == target }
        guard matching.count == 1 else { throw PilotError.unavailable }
        let encoded = try JSONSerialization.data(withJSONObject: matching[0])
        let item = try wireDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: encoded)
        guard item.eligible else { throw PilotError.unavailable }
        return item
    }
}

struct AttachmentRecoveryJournal {
    struct Plan: Codable {
        let binding: String
        let item: UUID
        let request: AttachmentMutationRequest
        let upload: AttachmentUploadMetadata?
        let removal: String?
    }

    struct Entry {
        let plan: Plan
        let bytes: Data

        func operation() throws -> VaultEndpoint.Operation {
            switch (plan.upload, plan.removal) {
            case (.some(let upload), nil):
                return .uploadAttachment(plan.item, AttachmentUpload(metadata: upload, bytes: bytes, request: plan.request))
            case (nil, .some(let id)) where VaultAttachment.validID(id) && bytes.isEmpty:
                return .removeAttachment(plan.item, id, plan.request)
            default: throw PilotError.attachmentIntegrity
            }
        }

        func confirm(_ reply: AttachmentMutationReceipt) throws -> String {
            guard reply.revision != plan.request.revision, let changed = reply.attachmentID, VaultAttachment.validID(changed) else {
                throw PilotError.attachmentUncertain
            }
            let record = reply.cipher.attachments?.first(where: { $0.id == changed })
            if let upload = plan.upload {
                guard record?.fileName == upload.fileName, record?.key == upload.key, record?.size == String(bytes.count) else {
                    throw PilotError.attachmentUncertain
                }
            } else {
                guard changed == plan.removal, record == nil else { throw PilotError.attachmentUncertain }
            }
            return changed
        }
    }

    let directory: URL
    let binding: String

    init(directory: URL, account: Account) {
        self.directory = directory
        binding = AttachmentWriteEncoding.digest(Data([account.server, account.id.uuidString].joined(separator: "\u{0}").utf8))
    }

    var path: URL { directory.appendingPathComponent("attachment-recovery-\(binding).sealed") }

    func read(key: LocalVaultKey, keyID: String?) throws -> Entry? {
        let data: Data
        do {
            data = try AttachmentWriteEncoding.read(path, maximum: VaultAttachment.maximumSize + 16_384)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
        guard let split = data.firstIndex(of: 10), (1...16_383).contains(split),
              let envelope = String(data: data.prefix(split), encoding: .utf8) else { throw PilotError.storage }
        let plaintext = try NativeSDK.openAttachmentRecovery(envelope, key: key)
        let plan = try JSONDecoder().decode(Plan.self, from: Data(plaintext.utf8))
        guard plan.binding == binding, plan.request.encryptedByKeyId == keyID,
              AttachmentWriteEncoding.revision(plan.request.revision),
              UUID(uuidString: plan.request.operation)?.uuidString.lowercased() == plan.request.operation else {
            throw PilotError.storage
        }
        return Entry(plan: plan, bytes: Data(data[(split + 1)...]))
    }

    func write(_ entry: Entry, key: LocalVaultKey) throws {
        let clear = String(decoding: try JSONEncoder().encode(entry.plan), as: UTF8.self)
        let sealed = try NativeSDK.sealAttachmentRecovery(clear, key: key)
        guard sealed.utf8.count < 16_384 else { throw PilotError.storage }
        var data = Data((sealed + "\n").utf8)
        data.append(entry.bytes)
        try DurableVaultFile.write(data, to: path)
    }

    func clear() throws {
        do { try FileManager.default.removeItem(at: path) }
        catch let error as CocoaError where error.code == .fileNoSuchFile { return }
        try DurableVaultFile.flushDirectory(directory)
    }

    var retained: Bool { FileManager.default.fileExists(atPath: path.path) }
}

enum AttachmentWriteEncoding {
    static func revision(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    static func digest(_ bytes: Data) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    static func read(_ path: URL, maximum: Int) throws -> Data {
        guard path.isFileURL else { throw PilotError.unavailable }
        let fd = open(path.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else {
            if errno == ENOENT { throw CocoaError(.fileReadNoSuchFile) }
            throw PilotError.unavailable
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var attributes = stat()
        guard fstat(fd, &attributes) == 0, attributes.st_mode & S_IFMT == S_IFREG,
              (0...Int64(maximum)).contains(attributes.st_size) else { throw PilotError.unavailable }
        var bytes = Data()
        bytes.reserveCapacity(Int(attributes.st_size))
        while let chunk = try handle.read(upToCount: min(65_536, maximum + 1 - bytes.count)), !chunk.isEmpty {
            bytes.append(chunk)
            guard bytes.count <= maximum else { throw PilotError.unavailable }
        }
        return bytes
    }

    static func plaintextDigest(_ source: URL) throws -> String {
        let access = source.startAccessingSecurityScopedResource()
        defer { if access { source.stopAccessingSecurityScopedResource() } }
        var plain = try read(source, maximum: VaultAttachment.maximumSize - 64)
        defer { plain.resetBytes(in: plain.indices) }
        return digest(plain)
    }
}

extension LocalVaultKey {
    func sealAttachment(_ source: URL, cipher: Data) throws -> (AttachmentUploadMetadata, Data) {
        let (metadata, sealed, _) = try sealAttachmentWithDigest(source, cipher: cipher)
        return (metadata, sealed)
    }

    func sealAttachmentWithDigest(_ source: URL, cipher: Data) throws -> (AttachmentUploadMetadata, Data, String) {
        let access = source.startAccessingSecurityScopedResource()
        defer { if access { source.stopAccessingSecurityScopedResource() } }
        guard let rawCipher = try JSONSerialization.jsonObject(with: cipher) as? [String: Any] else {
            throw PilotError.attachmentIntegrity
        }
        // Only forward the fields native seal_attachment inspects so large cipher bodies
        // (e.g. notes, sshKey blobs, custom fields, existing attachments) stay well within 8192 bytes.
        let allowedKeys: [String] = [
            "id", "type", "key", "edit", "viewPassword",
            "organizationId", "archivedDate", "deletedDate", "partialData", "data",
        ]
        var minimalCipher = [String: Any]()
        for fieldKey in allowedKeys {
            if let value = rawCipher[fieldKey] {
                minimalCipher[fieldKey] = value
            }
        }
        let input = try JSONSerialization.data(withJSONObject: [
            "name": source.lastPathComponent,
            "cipher": minimalCipher,
        ])
        var plain = try AttachmentWriteEncoding.read(source, maximum: VaultAttachment.maximumSize - 64)
        defer { plain.resetBytes(in: plain.indices) }
        let plainDigest = AttachmentWriteEncoding.digest(plain)
        var length = 0
        let result = plain.withUnsafeBytes { contents in
            input.withUnsafeBytes { metadata in
                claviger_sdk_seal_attachment(metadata.bindMemory(to: UInt8.self).baseAddress, metadata.count,
                    contents.bindMemory(to: UInt8.self).baseAddress, contents.count, &length, reference)
            }
        }
        guard let result else { throw PilotError.attachmentIntegrity }
        defer { claviger_sdk_release(result, length) }
        let data = Data(bytes: result, count: length)
        guard data.count >= 4 else { throw PilotError.attachmentIntegrity }
        let size = data.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
        guard (1...8192).contains(size), data.count - 4 > size else { throw PilotError.attachmentIntegrity }
        struct Header: Decodable { let fileName: String; let key: String }
        let header = try JSONDecoder().decode(Header.self, from: data[4..<(size + 4)])
        let sealed = Data(data[(size + 4)...])
        return (.init(fileName: header.fileName, key: header.key, sha256: AttachmentWriteEncoding.digest(sealed)), sealed, plainDigest)
    }
}
