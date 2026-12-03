import ClavigerCore
import CryptoKit
import Darwin
import Foundation

@main
struct ClavigerCLI {
    private static let usage = """
    Usage: claviger-cli list --server HTTPS --email EMAIL [--credentials-stdin]
           claviger-cli totp ITEM_ID --server HTTPS --email EMAIL [--credentials-stdin]
           claviger-cli attachments ITEM_ID --server HTTPS --email EMAIL [--credentials-stdin]
           claviger-cli download ITEM_ID ATTACHMENT_ID --output FILE --server HTTPS --email EMAIL [--credentials-stdin]
    """

    static func main() async {
        let arguments = Array(CommandLine.arguments.dropFirst())
        if arguments == ["--help"] {
            print(usage)
            return
        }
        do {
            try await run(Options(arguments))
        } catch CLIError.usage {
            fail(usage, code: 64)
        } catch CLIError.credentials {
            fail("Provide a password through a terminal or a JSON record on standard input.", code: 65)
        } catch CLIError.destination {
            fail("Choose a writable output path that does not already exist.", code: 73)
        } catch let error as PilotError {
            let code: Int32 = switch error {
            case .invalidCredentials, .authenticationCode, .unsupportedMFA, .wrongPassword, .reauthenticate, .signInRequired: 77
            case .network: 69
            case .invalidServer: 64
            default: 1
            }
            fail(error.localizedDescription, code: code)
        } catch {
            fail("Claviger could not complete the command.", code: 1)
        }
    }

    private enum CLIError: Error { case usage, credentials, destination }
    private enum Command { case list, totp(UUID), attachments(UUID), download(UUID, String) }

    private struct Options {
        let command: Command
        let endpoint: VaultEndpoint
        let email: String
        let useStdin: Bool
        let fixtureCA: Data?
        let destination: URL?

        init(_ arguments: [String]) throws {
            var tokens = ArraySlice(arguments)
            switch tokens.popFirst() {
            case "list": command = .list
            case "totp":
                guard let value = tokens.popFirst(), let id = UUID(uuidString: value) else { throw CLIError.usage }
                command = .totp(id)
            case "attachments":
                guard let value = tokens.popFirst(), let id = UUID(uuidString: value) else { throw CLIError.usage }
                command = .attachments(id)
            case "download":
                guard let value = tokens.popFirst(), let id = UUID(uuidString: value),
                      let attachment = tokens.popFirst(), attachment.utf8.count == 20,
                      attachment.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
                else { throw CLIError.usage }
                command = .download(id, attachment)
            default: throw CLIError.usage
            }
            var values: [String: String] = [:]
            var fromStdin = false
            var valueOptions = ["--server", "--email"]
            if case .download = command { valueOptions.append("--output") }
            #if CLAVIGER_FIXTURE_BUILD
            valueOptions.append("--fixture-ca")
            #endif
            while let flag = tokens.popFirst() {
                if flag == "--credentials-stdin", !fromStdin {
                    fromStdin = true
                } else {
                    guard valueOptions.contains(flag), values[flag] == nil, let value = tokens.popFirst(),
                          !value.isEmpty, !value.hasPrefix("--") else { throw CLIError.usage }
                    values[flag] = value
                }
            }
            guard let server = values["--server"], let login = values["--email"] else { throw CLIError.usage }
            if case .download = command {
                guard let output = values["--output"], !output.hasSuffix("/") else { throw CLIError.usage }
                destination = URL(fileURLWithPath: output, isDirectory: false)
            } else {
                destination = nil
            }
            endpoint = try VaultEndpoint(server)
            email = login.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard email.contains("@"), !email.contains(where: \.isWhitespace) else { throw CLIError.usage }
            useStdin = fromStdin
            #if CLAVIGER_FIXTURE_BUILD
            if let ca = values["--fixture-ca"] {
                let url = URL(string: endpoint.canonical)
                guard url?.host == "localhost", url?.port != nil, email.hasSuffix("@claviger.invalid") else {
                    throw CLIError.usage
                }
                let pem = try String(contentsOfFile: ca, encoding: .utf8)
                let base64 = pem.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }.joined()
                guard let der = Data(base64Encoded: base64), !der.isEmpty else { throw CLIError.credentials }
                fixtureCA = der
                return
            }
            #endif
            fixtureCA = nil
        }
    }

    private struct Credentials: Decodable {
        let password: String
        let authenticatorCode: String?
        let verificationPassword: String?

        static func read() throws -> Self {
            guard isatty(STDIN_FILENO) == 0 else { throw CLIError.credentials }
            let limit = 16_384
            var bytes = Data()
            defer { bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex) }
            while let chunk = try FileHandle.standardInput.read(upToCount: min(4096, limit + 1 - bytes.count)), !chunk.isEmpty {
                bytes.append(chunk)
                guard bytes.count <= limit else { throw CLIError.credentials }
            }
            guard let result = try? JSONDecoder().decode(Self.self, from: bytes), !result.password.isEmpty else {
                throw CLIError.credentials
            }
            return result
        }
    }

    private struct Row: Encodable {
        let id: UUID
        let name: String
        let type: ItemKind
    }

    private static func run(_ options: Options) async throws {
        if let destination = options.destination { try checkDestination(destination) }
        let credentials = try options.useStdin ? Credentials.read() : nil
        let password = try credentials?.password ?? prompt("Master password: ")
        let files = FileManager.default
        let temporary = options.fixtureCA != nil
        let base = temporary
            ? files.temporaryDirectory.appendingPathComponent("claviger-cli-\(UUID().uuidString)", isDirectory: true)
            : try files.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                .appendingPathComponent("Claviger CLI", isDirectory: true)
        let identity = Data("\(options.endpoint.canonical)\n\(options.email)".utf8)
        let account = SHA256.hash(data: identity).map { String(format: "%02x", $0) }.joined()
        defer { if temporary { try? files.removeItem(at: base) } }
        let session = VaultSession(stateDirectory: base.appendingPathComponent(account, isDirectory: true),
                                   fixtureCA: options.fixtureCA)
        let server = options.endpoint.canonical
        do {
            let vault: VaultPresentation
            do {
                vault = try await session.signIn(server: server, email: options.email, password: password,
                                                 code: credentials?.authenticatorCode ?? "", offline: false)
            } catch PilotError.authenticationCode where !options.useStdin {
                let code = try prompt("Authenticator code: ")
                vault = try await session.signIn(server: server, email: options.email, password: password,
                                                 code: code, offline: false)
            }
            switch options.command {
            case .list:
                let rows = vault.items.map { Row(id: $0.id, name: $0.name, type: $0.kind) }
                let encoder = JSONEncoder()
                encoder.outputFormatting = .sortedKeys
                let output = try encoder.encode(rows)
                try FileHandle.standardOutput.write(contentsOf: output + Data([10]))
            case .totp(let id):
                var disclosure = try await session.request(.copyTOTP, item: id)
                if case .prompt(let authorization) = disclosure {
                    let verification: String
                    if options.useStdin {
                        guard let supplied = credentials?.verificationPassword, !supplied.isEmpty else {
                            throw PilotError.wrongPassword
                        }
                        verification = supplied
                    } else {
                        verification = try prompt("Confirm master password: ")
                    }
                    disclosure = try await session.authorize(authorization, password: verification)
                }
                guard case .value(let code) = disclosure else { throw PilotError.unavailable }
                print(code)
            case .attachments(let id):
                let detail = try await session.detail(for: id)
                let rows: [[String: Any]] = detail.attachments.map {
                    ["id": $0.id, "name": detail.summary.reprompt ? NSNull() : $0.name as Any,
                     "encryptedSize": $0.encryptedSize]
                }
                let output = try JSONSerialization.data(withJSONObject: rows, options: [.sortedKeys])
                try FileHandle.standardOutput.write(contentsOf: output + Data([10]))
            case .download(let id, let attachment):
                guard let destination = options.destination else { throw CLIError.usage }
                let details = try await session.detail(for: id)
                let verification: String?
                if details.summary.reprompt && !options.useStdin {
                    verification = try prompt("Master password for this protected item: ")
                } else {
                    verification = credentials?.verificationPassword
                }
                let contents = try await session.downloadAttachment(item: id, attachment: attachment, passwordProof: verification)
                try saveAttachment(contents, at: destination)
                print("Attachment saved.")
            }
        } catch {
            await session.lock()
            throw error
        }
        await session.lock()
    }

    private static func checkDestination(_ destination: URL) throws {
        var entry = stat()
        guard lstat(destination.path, &entry) == -1, errno == ENOENT else { throw CLIError.destination }
    }

    private static func saveAttachment(_ contents: Data, at destination: URL) throws {
        try checkDestination(destination)
        let temporary = destination.deletingLastPathComponent().appendingPathComponent(".claviger-\(UUID())")
        let descriptor = open(temporary.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw CLIError.destination }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? file.close(); unlink(temporary.path) }
        do {
            try file.write(contentsOf: contents)
            try file.synchronize()
            try file.close()
        } catch {
            throw CLIError.destination
        }
        guard link(temporary.path, destination.path) == 0 else { throw CLIError.destination }
    }

    private static func prompt(_ message: String) throws -> String {
        var buffer = [CChar](repeating: 0, count: 16_385)
        defer { _ = buffer.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        let result = buffer.withUnsafeMutableBufferPointer { characters -> String? in
            guard let entry = readpassphrase(message, characters.baseAddress, characters.count, RPP_REQUIRE_TTY) else {
                return nil
            }
            return String(validatingCString: entry)
        }
        guard let result, !result.isEmpty, result.utf8.count < buffer.count - 1 else { throw CLIError.credentials }
        return result
    }

    private static func fail(_ message: String, code: Int32) -> Never {
        FileHandle.standardError.write(Data((message + "\n").utf8))
        exit(code)
    }
}
