import CClavigerSDK
import Foundation

public struct VaultAttachment: Identifiable, Decodable, Sendable {
    public let id: String
    public let name: String
    public let encryptedSize: Int

    var safeName: String {
        Self.validName(name) ? name : "Attachment"
    }

    static func validName(_ name: String) -> Bool {
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && name.utf8.count <= 1024
            && name != "." && name != ".."
            && name.rangeOfCharacter(from: CharacterSet.controlCharacters.union(.init(charactersIn: "/\\"))) == nil
    }

    static let maximumSize = 16 * 1024 * 1024

    static func validID(_ id: String) -> Bool {
        id.utf8.count == 20 && id.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

struct AttachmentRecord: Decodable, Sendable {
    let id: String
    let fileName: String
    let size: String
    let key: String?
    let url: String?

    func matches(_ other: AttachmentRecord) -> Bool {
        id == other.id && fileName == other.fileName && size == other.size && key == other.key
    }
}

struct AttachmentCipher: Decodable {
    let id: UUID
    let key: String?
    let attachments: [AttachmentRecord]?
}

extension Snapshot {
    func attachment(_ id: String, in item: UUID) throws -> (AttachmentRecord, Data) {
        struct Records: Decodable { let ciphers: [AttachmentCipher] }
        let records = try wireDecoder().decode(Records.self, from: payload)
        guard let cipher = records.ciphers.first(where: { $0.id == item }),
              let matches = cipher.attachments?.filter({ $0.id == id }),
              matches.count == 1, let record = matches.first else { throw PilotError.unavailable }
        let metadata = ["key": cipher.key, "attachmentKey": record.key].compactMapValues { $0 }
        return (record, try JSONEncoder().encode(metadata))
    }
}

extension LocalVaultKey {
    func openAttachment(_ encrypted: Data, metadata: Data) throws -> Data {
        var count = 0
        let result = metadata.withUnsafeBytes { record in
            encrypted.withUnsafeBytes { content in
                claviger_sdk_decrypt_attachment(record.bindMemory(to: UInt8.self).baseAddress, record.count,
                                                content.bindMemory(to: UInt8.self).baseAddress, content.count,
                                                &count, reference)
            }
        }
        guard let result else { throw PilotError.attachmentIntegrity }
        return Data(bytesNoCopy: result, count: count, deallocator: .custom { bytes, length in
            claviger_sdk_release(bytes.assumingMemoryBound(to: UInt8.self), length)
        })
    }
}
