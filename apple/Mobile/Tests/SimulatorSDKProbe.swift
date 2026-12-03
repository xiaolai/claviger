#if CLAVIGER_FIXTURE_BUILD
import Foundation

enum SimulatorSDKProbe {
    static func runIfRequested() async {
        guard CommandLine.arguments.contains("--fixture-run") else { return }
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let configuration = documents.appendingPathComponent("fixture-config.json")
        let state = documents.appendingPathComponent("fixture-result.txt")
        let result: String
        do {
            #if CLAVIGER_WRITE_BUILD
            if let index = CommandLine.arguments.firstIndex(of: "--fixture-attachment-write") {
                guard let phase = CommandLine.arguments.dropFirst(index + 1).first else {
                    throw PilotError.unavailable
                }
                try await checkVault(at: configuration, attachmentPhase: phase)
                try "Pass: Attachment fixture completed \(phase)."
                    .write(to: state, atomically: true, encoding: .utf8)
                return
            }
            #endif
            try await run(configuration: configuration)
            if CommandLine.arguments.contains("--fixture-attachment") {
                try "Pass: Protected attachment exported with exact bytes. Wrong proof, stale export, path traversal and replacement were refused."
                    .write(to: state, atomically: true, encoding: .utf8)
                return
            }
            let shared = CommandLine.arguments.contains("--fixture-shared")
            var message = "Pass: TOTP and passphrase vectors, sign-in, \(shared ? 7 : 6) online items, item OTP, lock, and six items after encrypted offline restart."
            if CommandLine.arguments.contains("--fixture-folders") {
                message += " Folder membership matched online and offline."
            }
            if shared {
                message += " Shared collection scope and proof passed online, and shared records were omitted offline."
            }
            if CommandLine.arguments.contains("--fixture-writer") {
                message += " Protected rename, archive, trash, restore and unarchive passed."
            }
            if CommandLine.arguments.contains("--fixture-legacy-snapshot") {
                message += " The snapshot written with the previous path binding reopened offline."
            }
            result = message
        } catch {
            result = "Fail: \(error.localizedDescription)"
        }
        try? result.write(to: state, atomically: true, encoding: .utf8)
    }

    private static func run(configuration: URL) async throws {
        if CommandLine.arguments.contains("--fixture-attachment") {
            try await checkVault(at: configuration)
            return
        }
        let rfc6238Seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let uri = "otpauth://totp/Fixture?secret=\(rfc6238Seed)&digits=8"
        let code = try NativeSDK.totp(seed: uri, at: Date(timeIntervalSince1970: 59))
        guard code.code == "94287082" else { throw PilotError.unavailable }
        let passphrase = try PassphraseOptions().generate()
        guard passphrase.split(separator: "-").count == 6 else { throw PilotError.unavailable }
        try await checkVault(at: configuration)
    }

    private struct Fixture: Decodable {
        let url: URL
        let primaryEmail: String
        let password: String
    }

    private static func checkVault(at configuration: URL, attachmentPhase: String? = nil) async throws {
        let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: configuration))
        guard let host = fixture.url.host, fixture.url.port != nil,
              (try? VaultEndpoint(fixture.url.absoluteString)) != nil,
              fixture.primaryEmail.hasSuffix("@claviger.invalid") else { throw PilotError.invalidServer }
        #if CLAVIGER_DEVICE_FIXTURE_BUILD && CLAVIGER_WRITE_BUILD
        if let attachmentPhase, CommandLine.arguments.contains("--fixture-system-trust") {
            let root = configuration.deletingLastPathComponent().appendingPathComponent("attachment-write-state")
            try await MobileAttachmentFixtureProbe.runWrite(attachmentPhase, server: fixture.url.absoluteString,
                email: fixture.primaryEmail, password: fixture.password, ca: nil, root: root)
            return
        }
        #endif
        guard FixtureTLS.permits(host: host) else { throw PilotError.invalidServer }
        let certificate = configuration.deletingLastPathComponent().appendingPathComponent("fixture.crt")
        let pem = try String(contentsOf: certificate, encoding: .utf8)
        let body = pem.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }.joined()
        guard let ca = Data(base64Encoded: body) else { throw PilotError.network }
        #if CLAVIGER_WRITE_BUILD
        if let attachmentPhase {
            let root = configuration.deletingLastPathComponent().appendingPathComponent("attachment-write-state")
            try await MobileAttachmentFixtureProbe.runWrite(attachmentPhase, server: fixture.url.absoluteString,
                email: fixture.primaryEmail, password: fixture.password, ca: ca, root: root)
            return
        }
        #endif
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        if CommandLine.arguments.contains("--fixture-attachment") {
            defer { try? FileManager.default.removeItem(at: root) }
            try await MobileAttachmentFixtureProbe.run(server: fixture.url.absoluteString, email: fixture.primaryEmail,
                                                      password: fixture.password, ca: ca, root: root)
            return
        }
        let storage = VaultStorage(directory: root)
        defer {
            try? storage.remove()
            try? FileManager.default.removeItem(at: root)
        }
        let editedItem = try await signIn(fixture, root: root, ca: ca)
        if CommandLine.arguments.contains("--fixture-legacy-snapshot") {
            #if CLAVIGER_DEVICE_FIXTURE_BUILD
            try storage.writeLegacyFixtureSnapshot()
            #else
            throw PilotError.unavailable
            #endif
        }
        let restarted = VaultSession(stateDirectory: root, fixtureCA: ca)
        guard try await restarted.restore() != nil else {
            throw NSError(domain: "Claviger vault fixture", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Offline snapshot missing after sign-in and lock."])
        }
        let vault = try await restarted.unlock(password: fixture.password)
        guard vault.items.count == 6, vault.collections.isEmpty, vault.stale else { throw PilotError.invalidSnapshot }
        if let editedItem, !vault.items.contains(where: { $0.id == editedItem && $0.name == writerName }) {
            throw PilotError.invalidSnapshot
        }
        try checkFolders(vault)
        try await restarted.logOut()
    }

    private static let writerName = "Claviger physical writer fixture"

    private static func signIn(_ fixture: Fixture, root: URL, ca: Data) async throws -> UUID? {
        let session = VaultSession(stateDirectory: root, fixtureCA: ca)
        let vault = try await session.signIn(server: fixture.url.absoluteString, email: fixture.primaryEmail,
                                             password: fixture.password, code: "", offline: true)
        try checkFolders(vault)
        let shared = CommandLine.arguments.contains("--fixture-shared")
        guard vault.items.count == (shared ? 7 : 6), !vault.stale,
              let item = vault.items.first(where: { $0.name == "Claviger TOTP fixture" }),
              case .rotating(let code, _) = try await session.request(.showTOTP, item: item.id),
              code.code.count == 8 else { throw PilotError.invalidSnapshot }
        if shared { try await checkShared(vault, session: session, password: fixture.password) }
        let editedItem = try await checkWriterIfRequested(vault, session: session, password: fixture.password)
        await session.lock()
        guard (try? await session.presentation()) == nil else { throw PilotError.unavailable }
        return editedItem
    }

    private static func checkWriterIfRequested(_ vault: VaultPresentation, session: VaultSession,
                                               password: String) async throws -> UUID? {
        guard CommandLine.arguments.contains("--fixture-writer") else { return nil }
        #if CLAVIGER_WRITE_BUILD
        guard let item = vault.items.first(where: { $0.name == "Claviger protected fixture" }), item.reprompt else {
            throw PilotError.invalidSnapshot
        }
        do {
            _ = try await session.prepareItemEdit(item: item.id, passwordProof: "incorrect fixture proof")
            throw PilotError.invalidSnapshot
        } catch PilotError.wrongPassword {}
        let draft = try await session.prepareItemEdit(item: item.id, passwordProof: password)
        let renamed = try await session.saveItemEdit(draft.id, change: .name(writerName))
        guard renamed.items.contains(where: { $0.id == item.id && $0.name == writerName }) else {
            throw PilotError.invalidSnapshot
        }
        do {
            _ = try await session.changeItemLifecycle(item.id, action: .archive, password: "incorrect fixture proof")
            throw PilotError.invalidSnapshot
        } catch PilotError.wrongPassword {}
        let steps: [(ItemLifecycleAction, ItemLifecycleState)] = [
            (.archive, .archived), (.trash, .trash), (.restore, .archived), (.unarchive, .active),
        ]
        for (action, expected) in steps {
            let updated = try await session.changeItemLifecycle(item.id, action: action, password: password)
            if expected == .active {
                guard updated.items.contains(where: { $0.id == item.id && $0.name == writerName }) else {
                    throw PilotError.invalidSnapshot
                }
            } else {
                guard updated.inactive.contains(where: { $0.id == item.id && $0.state == expected }) else {
                    throw PilotError.invalidSnapshot
                }
            }
        }
        return item.id
        #else
        throw PilotError.editUnsupported
        #endif
    }

    private static func checkShared(_ vault: VaultPresentation, session: VaultSession, password: String) async throws {
        let operation = ItemOperation.reveal(field: "password")
        guard vault.collections.map(\.name) == ["Claviger shared collection"],
              !vault.items.contains(where: { $0.name == "Claviger shared hidden" }),
              let item = vault.items.first(where: { $0.name == "Claviger shared visible" }),
              item.reprompt, item.collectionIDs == vault.collections.map(\.id),
              case .prompt(let ticket) = try await session.request(operation, item: item.id) else {
            throw PilotError.invalidSnapshot
        }
        do {
            _ = try await session.authorize(ticket, password: "incorrect fixture proof")
            throw PilotError.invalidSnapshot
        } catch PilotError.wrongPassword {}
        guard case .prompt(let fresh) = try await session.request(operation, item: item.id),
              case .value("fixture-shared-password") = try await session.authorize(fresh, password: password)
              else { throw PilotError.invalidSnapshot }
    }

    private static func checkFolders(_ vault: VaultPresentation) throws {
        guard CommandLine.arguments.contains("--fixture-folders") else { return }
        guard let folder = vault.folders.first(where: { $0.name == "Claviger folder fixture" }),
              vault.items.filter({ $0.folderID == folder.id }).map(\.name) == ["Claviger exact fill fixture"] else {
            throw PilotError.invalidSnapshot
        }
    }
}
#endif
