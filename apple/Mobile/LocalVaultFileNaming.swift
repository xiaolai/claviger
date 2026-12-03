import Foundation

public enum LocalVaultFileNamingError: LocalizedError, Equatable {
    case invalidFileName
    case fileAlreadyExists(String)

    public var errorDescription: String? {
        switch self {
        case .invalidFileName:
            return "Vault name cannot be '.' or '..', and cannot contain path separators or '..'."
        case .fileAlreadyExists(let fileName):
            return "A local vault named '\(fileName)' already exists. Choose a different name or open the existing vault."
        }
    }
}

public enum LocalVaultFileNaming {
    public static let defaultFileName = "vault-backup.dat"

    /// Sanitizes a user-supplied local vault filename.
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

    /// Resolves a safe target URL for a new local vault inside `directory` and fails if a file already exists there.
    public static func resolveNewVaultURL(
        name: String,
        in directory: URL,
        fileManager: FileManager = .default
    ) throws -> URL {
        let fileName = try sanitizeFileName(name)
        let targetURL = directory.appendingPathComponent(fileName, isDirectory: false)
        let canonicalParent = directory.standardizedFileURL.path
        let resolvedParent = targetURL.standardizedFileURL.deletingLastPathComponent().path
        guard resolvedParent == canonicalParent else {
            throw LocalVaultFileNamingError.invalidFileName
        }
        if fileManager.fileExists(atPath: targetURL.path) {
            throw LocalVaultFileNamingError.fileAlreadyExists(fileName)
        }
        return targetURL
    }
}
