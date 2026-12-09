import Darwin
import Foundation

enum MobileAttachmentSave {
    static func write(_ data: Data, named name: String, in directory: URL) throws {
        guard VaultAttachment.validName(name), directory.isFileURL,
              try directory.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true else {
            throw CocoaError(.fileWriteInvalidFileName)
        }
        let target = directory.appendingPathComponent(name, isDirectory: false)
        let stage = directory.appendingPathComponent(".claviger-" + UUID().uuidString, isDirectory: false)
        defer { try? FileManager.default.removeItem(at: stage) }
        try data.write(to: stage, options: [.atomic, .completeFileProtection])
        try Task.checkCancellation()
        guard renamex_np(stage.path, target.path, UInt32(RENAME_EXCL)) == 0 else {
            let code = errno
            if code == EEXIST { throw CocoaError(.fileWriteFileExists) }
            throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
        }
    }
}
