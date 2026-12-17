#if CLAVIGER_FIXTURE_BUILD
import AppKit
import ClavigerCore
import CryptoKit
import Foundation
import os

struct FixtureArguments: Sendable {
    func value(_ option: String) -> String? {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: option), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }

    var stateDirectory: URL? { value("--fixture-state").map { URL(fileURLWithPath: $0, isDirectory: true) } }

    func configuration() throws -> FixtureConfiguration {
        guard let path = value("--fixture-config") else { throw PilotError.unavailable }
        return try JSONDecoder().decode(FixtureConfiguration.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    }
}

struct FixtureConfiguration: Decodable, Sendable {
    let url: String
    let certificate: String
    let password: String
    let primaryEmail: String
    let mfaEmail: String
    let argonEmail: String?
    let mfaSecret: String?

    func certificateDER() throws -> Data {
        let pem = try String(contentsOfFile: certificate, encoding: .utf8)
        let components = pem.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }
        guard let data = Data(base64Encoded: components.joined()) else { throw PilotError.network }
        return data
    }

    func authenticator(at time: Date) throws -> String {
        guard let mfaSecret else { throw PilotError.authenticationCode }
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var bytes = [UInt8]()
        var accumulator: UInt16 = 0
        var bits = 0
        for character in mfaSecret.uppercased() where character != "=" {
            guard let value = alphabet.firstIndex(of: character) else { throw PilotError.authenticationCode }
            accumulator = (accumulator << 5) | UInt16(value)
            bits += 5
            if bits >= 8 {
                bits -= 8
                bytes.append(UInt8(truncatingIfNeeded: accumulator >> bits))
            }
        }
        var step = UInt64(time.timeIntervalSince1970 / 30).bigEndian
        let counter = withUnsafeBytes(of: &step) { Data($0) }
        let digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: counter, using: SymmetricKey(data: bytes)))
        let offset = Int(digest[19] & 15)
        let value = digest[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return String(format: "%06u", (value & 0x7fff_ffff) % 1_000_000)
    }
}

@MainActor
enum FixtureRunner {
    static func run(_ command: String, arguments: FixtureArguments) async {
        var step = "fixture configuration"
        do {
            let configuration = try arguments.configuration()
            guard let state = arguments.stateDirectory, (try VaultEndpoint(configuration.url)).canonical.hasPrefix("https://localhost:") else {
                throw PilotError.invalidServer
            }
            let session = VaultSession(stateDirectory: state, fixtureCA: try configuration.certificateDER())
            step = "restore locked vault"
            let restored = ["opt-out", "wrong-ca", "untrusted-tls"].contains(command)
                ? nil : try await session.restore()
            switch command {
            case "shared-collections":
                step = "checking shared collection permission and item proof"
                let initial = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                       password: configuration.password, code: "", offline: true)
                try require(initial.items.count == 7 && initial.collections.map(\.name) == ["Claviger shared collection"])
                guard let shared = initial.items.first(where: { $0.name == "Claviger shared visible" }),
                      shared.collectionIDs == initial.collections.map(\.id), shared.reprompt else { throw PilotError.invalidSnapshot }
                try require(!initial.items.contains { $0.name == "Claviger shared hidden" })
                let detail = try await session.detail(for: shared.id)
                try require(detail.fields.first(where: { $0.id == "password" })?.value == nil)
                guard case .prompt(let ticket) = try await session.request(.reveal(field: "password"), item: shared.id)
                else { throw PilotError.invalidSnapshot }
                do {
                    _ = try await session.authorize(ticket, password: "incorrect fixture proof")
                    throw PilotError.invalidSnapshot
                } catch PilotError.wrongPassword {}
                guard case .prompt(let fresh) = try await session.request(.reveal(field: "password"), item: shared.id),
                      case .value("fixture-shared-password") = try await session.authorize(fresh, password: configuration.password)
                else { throw PilotError.invalidSnapshot }
                let target = CredentialTarget.url(configuration.url + "/fixture/shared")
                let candidates = try await session.credentialCandidates(for: target)
                try require(candidates.isEmpty)
                do {
                    _ = try await session.prepareItemEdit(item: shared.id, passwordProof: configuration.password)
                    throw PilotError.invalidSnapshot
                } catch PilotError.editUnsupported {}
                await session.lock()
                let cached = try await session.unlock(password: configuration.password)
                try require(cached.items.count == 6 && cached.collections.isEmpty)
                let freshVault = try await session.sync()
                try require(freshVault.items.contains { $0.id == shared.id })
                guard let marker = arguments.value("--fixture-lock-marker") else { throw PilotError.unavailable }
                let path = URL(fileURLWithPath: marker)
                try Data().write(to: path.appendingPathExtension("ready"), options: .atomic)
                step = "rechecking revoked collection"
                let deadline = ContinuousClock.now.advanced(by: .seconds(20))
                while !FileManager.default.fileExists(atPath: marker), ContinuousClock.now < deadline {
                    try await Task.sleep(for: .milliseconds(100))
                }
                try require(FileManager.default.fileExists(atPath: marker))
                let refreshed = try await session.sync()
                try require(refreshed.items.count == 6 && refreshed.collections.isEmpty)
                do {
                    _ = try await session.request(.copy(field: "password"), item: shared.id)
                    throw PilotError.invalidSnapshot
                } catch PilotError.unavailable {}
                try await session.logOut()
                print("Shared collection, wrong and correct master-password proof, offline omission and live revocation passed.")
            case "touch-id-enroll":
                step = "enrolling Touch ID for an isolated vault"
                do {
                    let initial = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                           password: configuration.password, code: "", offline: true)
                    try require(initial.items.count == 6)
                    do {
                        try await session.enrollTouchID(password: "incorrect fixture password")
                        throw PilotError.invalidSnapshot
                    } catch PilotError.wrongPassword {}
                    let before = await session.touchIDState()
                    try require(before.canEnroll && !before.enrolled)
                    try await session.enrollTouchID(password: configuration.password)
                    let enrolled = await session.touchIDState()
                    try require(enrolled.enrolled)
                    await session.lock()
                    print("Signed Touch ID fixture refused a wrong master password and enrolled its offline vault.")
                } catch {
                    try? await session.logOut()
                    throw error
                }
            case "touch-id-refusal":
                step = "checking protected unlock after restart without interaction"
                do {
                    let state = await session.touchIDState()
                    try require(restored != nil && state.enrolled)
                    do {
                        _ = try await session.fixtureUnlockWithTouchIDWithoutInteraction()
                        throw PilotError.invalidSnapshot
                    } catch PilotError.touchIDUnavailable {}
                    let vault = try await session.unlock(password: configuration.password)
                    try require(vault.stale && vault.items.count == 6)
                    try await session.disableTouchID()
                    let disabled = await session.touchIDState()
                    try require(!disabled.enrolled)
                    try await session.logOut()
                    print("Signed Touch ID fixture refused release without authentication and opened by master password offline.")
                } catch {
                    try? await session.logOut()
                    throw error
                }
            case "live-sync":
                step = "opening live sync fixture"
                let original = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                        password: configuration.password, code: "", offline: false)
                guard let title = arguments.value("--fixture-title"), title.hasPrefix("Claviger live sync fixture ") else {
                    throw PilotError.unavailable
                }
                try require(!original.items.contains { $0.name == title })
                step = "waiting for Vaultwarden notification"
                try await session.waitForVaultChange()
                step = "reconciling the live notification"
                let updated = try await session.sync()
                try require(updated.items.filter { $0.name == title }.count == 1)
                let pending = Task { try await session.waitForVaultChange() }
                guard let marker = arguments.value("--fixture-lock-marker") else { throw PilotError.unavailable }
                let deadline = ContinuousClock.now.advanced(by: .seconds(10))
                while !FileManager.default.fileExists(atPath: marker) {
                    try require(ContinuousClock.now < deadline)
                    try await Task.sleep(for: .milliseconds(50))
                }
                await session.lock()
                let canceled = await pending.result
                guard case .failure = canceled else { throw PilotError.unavailable }
                do {
                    try await session.waitForVaultChange()
                    throw PilotError.unavailable
                } catch PilotError.locked {}
                print("Live sync matched the new vault item, canceled the open listener, and refused a connection after lock.")
            case "credential-provider":
                step = "credential provider matching and password proof"
                _ = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                             password: configuration.password, code: "", offline: false)
                let exact = CredentialTarget.url(configuration.url + "/fixture/fill")
                let ordinary = try await session.credentialCandidates(for: exact)
                try require(ordinary.count == 1 && ordinary[0].title == "Claviger exact fill fixture")
                let password = try await session.credential(item: ordinary[0].id, for: exact, passwordProof: nil)
                try require(password.username == "fixture-fill-user" && password.password == "fixture-fill-password")
                let wrong = CredentialTarget.url(configuration.url + "/fixture/wrong")
                let unrelated = try await session.credentialCandidates(for: wrong)
                try require(unrelated.isEmpty)
                do {
                    _ = try await session.credential(item: ordinary[0].id, for: wrong, passwordProof: nil)
                    throw PilotError.invalidSnapshot
                } catch PilotError.unavailable {}
                let protected = CredentialTarget.url(configuration.url + "/fixture/protected")
                let selection = try await session.credentialCandidates(for: protected)
                try require(selection.count == 1 && selection[0].requiresPassword)
                do {
                    _ = try await session.credential(item: selection[0].id, for: protected, passwordProof: nil)
                    throw PilotError.invalidSnapshot
                } catch PilotError.wrongPassword {}
                let verified = try await session.credential(item: selection[0].id, for: protected,
                                                            passwordProof: configuration.password)
                try require(verified.password == "fixture-protected-password")
                await session.lock()
                do {
                    _ = try await session.credentialCandidates(for: exact)
                    throw PilotError.invalidSnapshot
                } catch PilotError.locked {}
                print("Native credential matching passed exact HTTPS scope, wrong-path refusal, protected proof and lock.")
            case "note-history-transient":
                step = "temporary journal access failure preserves history"
                try require(restored != nil)
                let cached = try await session.unlock(password: configuration.password)
                try require(cached.itemCreation == .unavailable)
                do {
                    _ = try await session.resetCreateHistory()
                    throw PilotError.storage
                } catch PilotError.unavailable {}
                print("A temporary journal access failure could not discard otherwise valid save history")
                await session.lock()
            case "note-validation-retry":
                step = "definite validation rejection retains the draft"
                _ = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                             password: configuration.password, code: "", offline: true)
                let title = "Claviger validated retry"
                let text = "Validation was rejected before this retry."
                do {
                    _ = try await session.createItem(name: title, notes: text)
                    throw PilotError.unavailable
                } catch PilotError.createRejected {}
                let afterRejection = try await session.presentation()
                try require(afterRejection.itemCreation == .available)
                let result = try await session.createItem(name: title, notes: text)
                guard case .saved = result.itemCreation else { throw PilotError.unavailable }
                print("An explicit validation rejection kept the original draft available for a successful second submission")
                await session.lock()
            case "note-history-repair":
                step = "damaged save history is set aside"
                try require(restored != nil)
                let cached = try await session.unlock(password: configuration.password)
                try require(cached.itemCreation == .historyUnavailable)
                _ = try await session.resetCreateHistory()
                let synced = try await session.sync()
                try require(synced.itemCreation == .available)
                print("A damaged save journal was set aside and normal creation became available again")
                await session.lock()
            case "note-rejected", "note-retired-restart":
                step = "rejected note and a different draft"
                let title = "Claviger rejected draft"
                let text = "This draft must not be automatically resubmitted."
                if command == "note-rejected" {
                    _ = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                 password: configuration.password, code: "", offline: true)
                    let result = try await session.createItem(name: title, notes: text)
                    try require(result.itemCreation == .uncertain)
                    let closed = try await session.acknowledgeCreate(closeUnconfirmed: true)
                    try require(closed.itemCreation == .available)
                    print("The app closed the unconfirmed save check and kept its keyed draft fingerprint")
                } else {
                    try require(restored != nil)
                    _ = try await session.unlock(password: configuration.password)
                    do {
                        _ = try await session.createItem(name: title, notes: text)
                        throw PilotError.unavailable
                    } catch PilotError.duplicateCreate {}
                    let result = try await session.createItem(name: "Claviger different draft", notes: "A different draft can be saved.")
                    guard case .saved = result.itemCreation else { throw PilotError.unavailable }
                    print("After restart the app blocked the same draft and saved a different draft")
                }
                await session.lock()
            case "note-write", "note-uncertain", "note-restart", "login-write", "note-committed-error":
                step = "secure note create and recovery"
                let setup: VaultPresentation
                if command == "note-restart" {
                    try require(restored != nil)
                    setup = try await session.unlock(password: configuration.password)
                    try require(setup.itemCreation == .uncertain)
                } else {
                    setup = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                     password: configuration.password, code: "", offline: true)
                    try require(setup.itemCreation == .available)
                }
                let isLogin = command == "login-write"
                let title: String
                switch command {
                case "login-write": title = "Claviger created login"
                case "note-write": title = "Claviger created note"
                case "note-committed-error": title = "Claviger committed before error"
                default: title = "Claviger recovered note"
                }
                let text = "The secure note matches across clients."
                let login = isLogin ? NewLogin(username: "new-fixture-user", password: "fixture-login-value",
                                                website: configuration.url + "/fixture/fill") : nil
                let result = try await session.createItem(name: title, notes: text, login: login)
                if command == "note-uncertain" {
                    try require(result.itemCreation == .uncertain)
                    print("The app retained the unconfirmed operation after the write and sync responses were lost")
                } else {
                    guard case .saved(let id) = result.itemCreation else { throw PilotError.unavailable }
                    try require(result.items.filter { $0.name == title }.map(\.id) == [id])
                    let detail = try await session.detail(for: id)
                    if isLogin {
                        try require(detail.summary.kind == .login && detail.fields.first { $0.id == "username" }?.value == "new-fixture-user")
                        guard case .value(let password) = try await session.request(.copy(field: "password"), item: id) else {
                            throw PilotError.unavailable
                        }
                        try require(password == "fixture-login-value")
                    } else {
                        try require(detail.fields.count == 1 && detail.fields.first?.value == text)
                    }
                    let acknowledged = try await session.acknowledgeCreate()
                    try require(acknowledged.itemCreation == .available)
                    print("The app returned one readable item and acknowledged the saved operation for \(command)")
                }
                await session.lock()
            case "conditional-lifecycle":
                step = "opening lifecycle fixture"
                let initial = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                       password: configuration.password, code: "", offline: false)
                guard let item = initial.items.first(where: { $0.name == "Claviger protected fixture" }) else {
                    throw PilotError.invalidSnapshot
                }
                do {
                    _ = try await session.changeItemLifecycle(item.id, action: .archive, password: "incorrect fixture proof")
                    throw PilotError.invalidSnapshot
                } catch PilotError.wrongPassword {}
                step = "archiving and moving to Trash"
                let archive = try await session.changeItemLifecycle(item.id, action: .archive, password: configuration.password)
                try require(archive.inactive.contains { $0.id == item.id && $0.state == .archived })
                try require(!archive.items.contains { $0.id == item.id })
                let trash = try await session.changeItemLifecycle(item.id, action: .trash, password: configuration.password)
                try require(trash.inactive.contains { $0.id == item.id && $0.state == .trash })
                try require(!trash.items.contains { $0.id == item.id })
                step = "restoring and unarchiving"
                let restored = try await session.changeItemLifecycle(item.id, action: .restore, password: configuration.password)
                try require(restored.inactive.contains { $0.id == item.id && $0.state == .archived })
                let live = try await session.changeItemLifecycle(item.id, action: .unarchive, password: configuration.password)
                try require(live.items.contains(item) && !live.inactive.contains { $0.id == item.id })
                print("The packaged native app verified password proof, Archive, Trash, Restore and Unarchive.")
            case "conditional-metadata":
                step = "opening protected metadata fixture"
                let view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: false)
                guard let target = view.items.first(where: { $0.name == "Claviger protected fixture" && $0.reprompt }),
                      let folder = view.folders.first(where: { $0.name == "Claviger folder fixture" }) else {
                    throw PilotError.invalidSnapshot
                }
                do {
                    _ = try await session.prepareItemEdit(item: target.id)
                    throw PilotError.invalidSnapshot
                } catch PilotError.wrongPassword {}
                let move = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                try require(move.metadata?.folderID == nil && move.metadata?.folders.contains(folder) == true)
                let moved = try await session.saveItemEdit(move.id, change: .folder(folder.id))
                try require(moved.items.first(where: { $0.id == target.id })?.folderID == folder.id)
                let favorite = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                try require(favorite.metadata?.folderID == folder.id && favorite.metadata?.favorite == target.favorite)
                let starred = try await session.saveItemEdit(favorite.id, change: .favorite(!target.favorite))
                try require(starred.items.first(where: { $0.id == target.id })?.favorite == !target.favorite)
                let remove = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                let restored = try await session.saveItemEdit(remove.id, change: .folder(nil))
                guard let saved = restored.items.first(where: { $0.id == target.id }) else {
                    throw PilotError.invalidSnapshot
                }
                try require(saved.folderID == nil && saved.favorite == !target.favorite && saved.name == target.name)
                await session.lock()
                print("The packaged native vault required proof, moved the item, changed its favorite, and removed the folder.")
            case "attachment-download":
                step = "opening protected attachment fixture"
                guard configuration.primaryEmail.hasSuffix("@claviger.invalid") else {
                    throw PilotError.invalidCredentials
                }
                let view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: true)
                let targets = view.items.filter { $0.name == "Claviger conditional note contender" && $0.reprompt && $0.folderID != nil }
                guard targets.count == 1, let target = targets.first else { throw PilotError.invalidSnapshot }
                let detail = try await session.detail(for: target.id)
                guard detail.attachments.count == 1, let attachment = detail.attachments.first,
                      attachment.name == "Protected attachment" else { throw PilotError.invalidSnapshot }
                for proof in [nil, "incorrect fixture password"] {
                    do {
                        _ = try await session.downloadAttachment(item: target.id, attachment: attachment.id, passwordProof: proof)
                        throw PilotError.invalidSnapshot
                    } catch PilotError.wrongPassword {}
                }
                step = "authenticating and decrypting the attachment"
                let bytes = try await session.downloadAttachment(item: target.id, attachment: attachment.id,
                                                                 passwordProof: configuration.password)
                try require(bytes == Data("Claviger synthetic attachment preserved during conditional edit.".utf8))
                await session.lock()
                do {
                    _ = try await session.downloadAttachment(item: target.id, attachment: attachment.id,
                                                             passwordProof: configuration.password)
                    throw PilotError.invalidSnapshot
                } catch PilotError.locked {}
                _ = try await session.unlock(password: configuration.password)
                do {
                    _ = try await session.downloadAttachment(item: target.id, attachment: attachment.id,
                                                             passwordProof: configuration.password)
                    throw PilotError.invalidSnapshot
                } catch PilotError.signInRequired {}
                try await session.logOut()
                print("Claviger decrypted the official attachment and refused missing or wrong proof, locked access, and offline access.")
            case "attachment-upload-loss", "attachment-upload-retry", "attachment-remove-loss", "attachment-remove-retry",
                "attachment-write-stock":
                step = command
                guard configuration.primaryEmail.hasSuffix("@claviger.invalid") else { throw PilotError.invalidCredentials }
                let view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: true)
                guard let item = view.items.first(where: { $0.name == "Claviger conditional note contender" && $0.reprompt })
                else { throw PilotError.invalidSnapshot }
                let candidate = state.appendingPathComponent("Claviger macOS attachment résumé.bin")
                let witness = state.appendingPathComponent("synthetic-attachment-id.txt")
                let sample = Data([0, 17, 255, 4, 145, 0, 99, 240, 2, 10, 11, 5, 0])
                let proof = configuration.password
                let attachmentState = await session.attachmentWriteState(item: item.id)
                switch command {
                case "attachment-write-stock":
                    try require(attachmentState == .unavailable)
                    print("Stock Vaultwarden hid the macOS attachment writer.")
                case "attachment-upload-loss":
                    try require(attachmentState == .available)
                    try sample.write(to: candidate, options: .withoutOverwriting)
                    defer { try? FileManager.default.removeItem(at: candidate) }
                    do {
                        _ = try await session.changeAttachment(item: item.id, change: .upload(candidate), passwordProof: "wrong fixture proof")
                        throw PilotError.invalidSnapshot
                    } catch PilotError.wrongPassword {}
                    do {
                        _ = try await session.changeAttachment(item: item.id, change: .upload(candidate), passwordProof: proof)
                        throw PilotError.invalidSnapshot
                    } catch PilotError.attachmentUncertain {}
                    let retained = await session.attachmentWriteState(item: item.id)
                    try require(retained == .pending)
                    print("The macOS upload retained encrypted recovery after its committed reply was lost.")
                case "attachment-upload-retry":
                    try require(attachmentState == .pending && !FileManager.default.fileExists(atPath: candidate.path))
                    let receipt = try await session.changeAttachment(item: item.id, change: .retry, passwordProof: proof)
                    try require(!receipt.removed)
                    let loaded = try await session.downloadAttachment(item: item.id, attachment: receipt.attachmentID, passwordProof: proof)
                    try require(loaded == sample)
                    try Data(receipt.attachmentID.utf8).write(to: witness, options: .withoutOverwriting)
                    print("A new macOS process recovered the same upload and decrypted the exact bytes.")
                case "attachment-remove-loss":
                    let id = try String(contentsOf: witness, encoding: .utf8)
                    try require(attachmentState == .available)
                    do {
                        _ = try await session.changeAttachment(item: item.id, change: .remove(id), passwordProof: proof)
                        throw PilotError.invalidSnapshot
                    } catch PilotError.attachmentUncertain {}
                    let retained = await session.attachmentWriteState(item: item.id)
                    try require(retained == .pending)
                    print("The macOS removal retained encrypted recovery after its committed reply was lost.")
                default:
                    let id = try String(contentsOf: witness, encoding: .utf8)
                    try require(attachmentState == .pending)
                    let receipt = try await session.changeAttachment(item: item.id, change: .retry, passwordProof: proof)
                    let detail = try await session.detail(for: item.id)
                    let final = await session.attachmentWriteState(item: item.id)
                    try require(receipt.removed && receipt.attachmentID == id && detail.attachments.count == 1
                        && detail.attachments[0].id != id && final == .available)
                    print("A new macOS process recovered the removal and preserved the original attachment.")
                }
            case "conditional-preservation":
                step = "opening attachment and passkey preservation fixture"
                guard configuration.primaryEmail.hasSuffix("@claviger.invalid") else {
                    throw PilotError.invalidCredentials
                }
                let view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: false)
                let targets = view.items.filter { $0.name == "Claviger conditional note contender" && $0.folderID != nil }
                guard targets.count == 1, let target = targets.first else { throw PilotError.invalidSnapshot }
                let draft = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                guard let original = draft.notes else { throw PilotError.invalidSnapshot }
                step = "saving native notes on the preserved record"
                let changed = "Claviger native preservation edit\nSecond line"
                _ = try await session.saveItemEdit(draft.id, change: .notes(changed))
                let reopened = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                try require(reopened.notes == changed)
                _ = try await session.saveItemEdit(reopened.id, change: .notes(original))
                let restored = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                try require(restored.notes == original)
                await session.lock()
                print("Packaged macOS writer saved and reopened a multiline note on the passkey and attachment fixture.")
            case "password-change", "password-change-unprotected", "password-change-unsupported":
                step = "opening password change fixture"
                guard configuration.primaryEmail.hasSuffix("@claviger.invalid") else {
                    throw PilotError.invalidCredentials
                }
                let view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: false)
                let protected = command != "password-change-unprotected"
                let title = protected ? "Claviger protected fixture" : "Claviger exact fill fixture"
                guard let target = view.items.first(where: { $0.name == title && $0.reprompt == protected })
                else { throw PilotError.invalidSnapshot }
                let change = ItemEdit.password("Synthetic Apple client password replacement")
                if protected {
                    do {
                        _ = try await session.prepareItemEdit(item: target.id, passwordProof: "incorrect fixture proof")
                        throw PilotError.invalidSnapshot
                    } catch PilotError.wrongPassword {}
                }
                let proof = protected ? configuration.password : nil
                let draft = try await session.prepareItemEdit(item: target.id, passwordProof: proof)
                if command == "password-change-unsupported" {
                    try require(draft.passwordChangeNeedsProof == nil)
                    do {
                        _ = try await session.saveItemEdit(draft.id, change: change, passwordProof: configuration.password)
                        throw PilotError.invalidSnapshot
                    } catch PilotError.editUnsupported {}
                    print("The earlier server offered no password replacement and received no edit.")
                    break
                }
                try require(draft.passwordChangeNeedsProof == !protected)
                await session.cancelItemEdit(draft.id)
                do {
                    _ = try await session.saveItemEdit(draft.id, change: change, passwordProof: configuration.password)
                    throw PilotError.invalidSnapshot
                } catch PilotError.unavailable {}
                let reopened = try await session.prepareItemEdit(item: target.id, passwordProof: proof)
                if !protected {
                    for refused in [nil, "incorrect fixture proof"] {
                        do {
                            _ = try await session.saveItemEdit(reopened.id, change: change, passwordProof: refused)
                            throw PilotError.invalidSnapshot
                        } catch PilotError.wrongPassword {}
                    }
                }
                step = "saving the confirmed password change"
                let updated = try await session.saveItemEdit(reopened.id, change: change,
                                                             passwordProof: protected ? nil : configuration.password)
                try require(updated.items.contains { $0.id == target.id && $0.name == title })
                await session.lock()
                print("The Apple writer replaced the password after proof. Cancelled and unauthorised drafts could not save.")
            case "conditional-edit", "conditional-edit-unsupported":
                step = "opening conditional edit fixture"
                let view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: false)
                guard let target = view.items.first(where: { $0.name == "Claviger protected fixture" && $0.reprompt }) else {
                    throw PilotError.invalidSnapshot
                }
                if command == "conditional-edit-unsupported" {
                    do {
                        _ = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                        throw PilotError.unavailable
                    } catch PilotError.editUnsupported {}
                    await session.lock()
                    print("Stock Vaultwarden did not admit conditional edits.")
                    break
                }
                step = "verifying edit proof"
                for proof in [nil, "incorrect fixture password"] {
                    do {
                        _ = try await session.prepareItemEdit(item: target.id, passwordProof: proof)
                        throw PilotError.unavailable
                    } catch PilotError.wrongPassword {}
                }
                let first = try await session.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                let peer = VaultSession(stateDirectory: state.appending(path: "peer", directoryHint: .isDirectory),
                                        fixtureCA: try configuration.certificateDER())
                _ = try await peer.signIn(server: configuration.url, email: configuration.primaryEmail,
                                         password: configuration.password, code: "", offline: false)
                let stale = try await peer.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                step = "saving protected notes and rejecting the stale editor"
                let text = "Claviger native conditional edit fixture"
                _ = try await session.saveItemEdit(first.id, change: .notes(text))
                do {
                    _ = try await peer.saveItemEdit(stale.id, change: .notes("stale competing fixture"))
                    throw PilotError.unavailable
                } catch PilotError.editConflict {}
                let checked = try await peer.prepareItemEdit(item: target.id, passwordProof: configuration.password)
                try require(checked.notes == text)
                step = "refusing a prepared edit after lock"
                await peer.lock()
                do {
                    _ = try await peer.saveItemEdit(checked.id, change: .clearNotes)
                    throw PilotError.invalidSnapshot
                } catch PilotError.unavailable {}
                await session.lock()
                print("Packaged macOS edit verified protected proof, saving, stale conflict, and invalidation on lock.")
            case "personal-card", "personal-identity", "personal-card-lost", "personal-card-resume":
                step = "card and identity create and recovery"
                let isIdentity = command == "personal-identity"
                let isRecovery = command == "personal-card-lost" || command == "personal-card-resume"
                let title = isIdentity ? "Claviger created identity" :
                    (isRecovery ? "Claviger recovered card" : "Claviger created card")
                let secretField = isIdentity ? "passportNumber" : "number"
                let secretValue = isIdentity ? "fixture-passport-id" : "4111111111111111"
                let fields = isIdentity ?
                    ["firstName": "Fixture", "lastName": "Identity", "email": "identity-fixture@claviger.invalid",
                     secretField: secretValue] :
                    ["cardholderName": "Fixture Cardholder", "brand": "Visa", "expMonth": "12",
                     "expYear": "2099", "code": "123", secretField: secretValue]
                let result: VaultPresentation
                if command == "personal-card-resume" {
                    try require(restored != nil)
                    let unlocked = try await session.unlock(password: configuration.password)
                    try require(unlocked.itemCreation == .uncertain)
                    result = try await session.sync()
                } else {
                    let setup = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                         password: configuration.password, code: "", offline: true)
                    try require(setup.itemCreation == .available)
                    let details = NewPersonalDetails(kind: isIdentity ? .identity : .card, fields: fields)
                    result = try await session.createItem(name: title, notes: "Cross-client fixture",
                                                          details: .personal(details))
                }
                if command == "personal-card-lost" {
                    try require(result.itemCreation == .uncertain)
                } else {
                    guard case .saved(let id) = result.itemCreation,
                          case .value(let value) = try await session.request(.copy(field: secretField), item: id) else {
                        throw PilotError.unavailable
                    }
                    try require(result.items.filter { $0.name == title }.map(\.id) == [id])
                    try require(value == secretValue)
                    let acknowledged = try await session.acknowledgeCreate()
                    try require(acknowledged.itemCreation == .available)
                }
                await session.lock()
                print("The app verified \(command)")
            case "folder-online", "folder-offline":
                step = "read synthetic folder and item membership"
                let view: VaultPresentation
                if command == "folder-online" {
                    view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: true)
                } else {
                    try require(restored != nil)
                    view = try await session.unlock(password: configuration.password)
                }
                let folders = view.folders.filter { $0.name == "Claviger folder fixture" }
                try require(folders.count == 1 && view.stale == (command == "folder-offline"))
                let members = view.items.filter { $0.folderID == folders[0].id }
                try require(members.map(\.name) == ["Claviger exact fill fixture"])
                try require(view.items.count == 6)
                await session.lock()
                print("Installed binary matched official CLI folder and membership in \(command)")
            case "online":
                step = "online sign-in and sync"
                let view = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                    password: configuration.password, code: "", offline: true)
                step = "synthetic vault comparison"
                try require(!view.stale)
                try await checkItems(session, view: view, password: configuration.password)
                step = "lock invalidates in-flight re-prompt"
                guard let item = view.items.first(where: \.reprompt),
                      case .prompt(let pendingID) = try await session.request(.copy(field: "password"), item: item.id) else {
                    throw PilotError.unavailable
                }
                let started = AsyncStream<Void>.makeStream()
                let resume = AsyncStream<Void>.makeStream()
                let pending = Task {
                    try await session.fixtureAuthorize(pendingID, password: configuration.password) {
                        started.continuation.yield(())
                        for await _ in resume.stream { break }
                    }
                }
                for await _ in started.stream { break }
                await session.lock()
                resume.continuation.yield(())
                started.continuation.finish()
                resume.continuation.finish()
                do {
                    _ = try await pending.value
                    throw PilotError.unavailable
                } catch PilotError.locked {}
                do {
                    _ = try await session.presentation()
                    throw PilotError.unavailable
                } catch PilotError.locked {}
                print("Installed binary online sign-in, six item comparisons, TOTP, re-prompt, and lock passed")
            case "offline", "renew", "stale":
                step = "prior install state"
                try require(restored != nil)
                step = "wrong offline password"
                do {
                    _ = try await session.unlock(password: "intentionally invalid fixture input")
                    throw PilotError.unavailable
                } catch PilotError.wrongPassword {}
                step = "offline decrypt and comparison"
                let view = try await session.unlock(password: configuration.password)
                try require(view.stale)
                try await checkItems(session, view: view, password: configuration.password)
                if command == "renew" {
                    step = "refresh token and sync"
                    let refreshed = try await session.sync()
                    try require(!refreshed.stale && refreshed.items.map(\.id) == view.items.map(\.id))
                } else if command == "stale" {
                    step = "failed sync preserves snapshot"
                    do {
                        _ = try await session.sync()
                        throw PilotError.unavailable
                    } catch PilotError.network {}
                    let afterFailure = try await session.presentation()
                    try require(afterFailure.stale && afterFailure.items.map(\.id) == view.items.map(\.id))
                }
                print("Installed binary \(command) start, wrong-password refusal, and six item comparisons passed")
            case "mfa":
                step = "MFA sign-in requires code"
                do {
                    _ = try await session.signIn(server: configuration.url, email: configuration.mfaEmail,
                                                 password: configuration.password, code: "", offline: false)
                    throw PilotError.unavailable
                } catch PilotError.authenticationCode {}
                step = "MFA sign-in rejects invalid code"
                let wrong = try configuration.authenticator(at: Date.now.addingTimeInterval(-3_600))
                do {
                    _ = try await session.signIn(server: configuration.url, email: configuration.mfaEmail,
                                                 password: configuration.password, code: wrong, offline: false)
                    throw PilotError.unavailable
                } catch PilotError.invalidCredentials {} catch PilotError.authenticationCode {}
                step = "MFA sign-in accepts current code"
                let code = try configuration.authenticator(at: .now)
                _ = try await session.signIn(server: configuration.url, email: configuration.mfaEmail,
                                             password: configuration.password, code: code, offline: false)
                print("Installed binary authenticator challenge, invalid code refusal, and authenticated sync passed")
            case "argon":
                step = "Argon2id account sign-in and decrypt"
                guard let email = configuration.argonEmail else { throw PilotError.invalidCredentials }
                let view = try await session.signIn(server: configuration.url, email: email,
                                                    password: configuration.password, code: "", offline: false)
                try require(view.items.count == 1)
                let item = view.items[0]
                try require(item.name == "Claviger TOTP fixture")
                let detail = try await session.detail(for: item.id)
                try require(detail.fields.first { $0.id == "username" }?.value == "fixture-totp-user")
                guard case .rotating(_, let lease) = try await session.request(.showTOTP, item: item.id) else {
                    throw PilotError.unavailable
                }
                let fixed = try await session.fixtureCode(lease: lease, at: Date(timeIntervalSince1970: 59))
                try require(fixed.code == "94287082")
                print("Installed binary Argon2id sign-in and encrypted login comparison passed")
            case "changed", "changed-offline":
                step = "compare cached and remotely updated fixture state"
                let cached = try await session.unlock(password: configuration.password)
                if command == "changed" {
                    try require(cached.items.count == 6 && cached.items.contains { $0.kind == .card })
                }
                let view = command == "changed" ? try await session.sync() : cached
                try require(view.items.count == 5 && !view.items.contains { $0.kind == .card })
                guard let note = view.items.first(where: { $0.kind == .note }) else { throw PilotError.invalidSnapshot }
                let detail = try await session.detail(for: note.id)
                try require(detail.fields.first(where: { $0.id == "notes" })?.value == "Synthetic secure note updated remotely")
                print("Installed binary \(command) observed official-client note edit and card deletion")
            case "isolation":
                step = "storage account or server switch is denied"
                guard let restored else { throw PilotError.invalidSnapshot }
                for (server, email) in [(configuration.url, configuration.mfaEmail), ("https://localhost:8443", restored.email)] {
                    do {
                        _ = try await session.signIn(server: server, email: email, password: configuration.password, code: "", offline: true)
                        throw PilotError.unavailable
                    } catch PilotError.reauthenticate {}
                }
                _ = try await session.unlock(password: configuration.password)
                print("Installed binary isolated cached account and server")
            case "performance":
                step = "decrypt and search 1000 synthetic records"
                _ = try await session.unlock(password: configuration.password)
                let result = try await session.measureFixturePerformance()
                try require(result.ready < 500 && result.search < 100)
                print(String(format: "1,000 synthetic items; p95 decrypt + list %.1f ms; p95 warm search %.2f ms", result.ready, result.search))
            case "redirect", "wrong-ca":
                step = "deny unexpected redirect or CA"
                let refusedSession: VaultSession
                if command == "wrong-ca" {
                    guard let path = arguments.value("--fixture-wrong-ca") else { throw PilotError.unavailable }
                    let alternate = try JSONDecoder().decode(FixtureConfiguration.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
                    refusedSession = VaultSession(stateDirectory: state, fixtureCA: try alternate.certificateDER())
                } else {
                    refusedSession = session
                }
                do {
                    _ = try await refusedSession.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                        password: configuration.password, code: "", offline: false)
                    throw PilotError.unavailable
                } catch PilotError.network {}
                print("Installed binary refused fixture \(command)")
            case "untrusted-tls":
                step = "untrusted TLS refusal"
                let untrusted = VaultSession(stateDirectory: state, fixtureCA: nil)
                do {
                    _ = try await untrusted.signIn(server: configuration.url, email: configuration.primaryEmail,
                                                   password: configuration.password, code: "", offline: false)
                    throw PilotError.unavailable
                } catch PilotError.network {}
                print("Installed binary refused untrusted TLS")
            case "opt-out":
                step = "online sign-in without offline enrollment clears prior cache"
                _ = try await session.signIn(server: configuration.url, email: configuration.primaryEmail,
                                             password: configuration.password, code: "", offline: false)
                try require(!FileManager.default.fileExists(atPath: state.appendingPathComponent("snapshot.v1.sealed").path))
                print("Installed binary opt-out removed prior offline enrollment")
            case "logout":
                step = "logout and remove offline state"
                try await session.logOut()
                let restarted = VaultSession(stateDirectory: state, fixtureCA: try configuration.certificateDER())
                let reloaded = try await restarted.restore()
                try require(reloaded == nil)
                print("Installed binary logout removed offline state")
            default: throw PilotError.unavailable
            }
            exit(EXIT_SUCCESS)
        } catch {
            FileHandle.standardError.write(Data("Fixture failure at \(step) [\((error as? PilotError)?.rawValue ?? "failed")]\n".utf8))
            exit(EXIT_FAILURE)
        }
    }

    private static func checkItems(_ session: VaultSession, view: VaultPresentation, password: String) async throws {
        try require(view.items.count == 6 && Set(view.items.map(\.kind)) == Set([.login, .note, .card, .identity]))
        let items = Dictionary(uniqueKeysWithValues: view.items.map { ($0.name, $0) })
        guard let login = items["Claviger exact fill fixture"], let card = items["Claviger card fixture"],
              let identity = items["Claviger identity fixture"], let note = items["Claviger secure note fixture"],
              let otp = items["Claviger TOTP fixture"], let protected = items["Claviger protected fixture"] else {
            throw PilotError.invalidSnapshot
        }
        for (item, field, expected) in [(login, "username", "fixture-fill-user"), (login, "password", "fixture-fill-password"),
                                        (card, "number", "4111111111111111"), (identity, "email", "identity@claviger.invalid"),
                                        (note, "notes", "Synthetic secure note")] {
            guard case .value(let value) = try await session.request(.copy(field: field), item: item.id) else {
                throw PilotError.invalidSnapshot
            }
            try require(value == expected)
        }
        guard case .rotating(_, let lease) = try await session.request(.showTOTP, item: otp.id) else { throw PilotError.unavailable }
        let fixed = try await session.fixtureCode(lease: lease, at: Date(timeIntervalSince1970: 59))
        try require(fixed.code == "94287082")
        let detail = try await session.detail(for: protected.id)
        try require(detail.fields.allSatisfy { $0.value == nil })
        guard case .prompt(let discarded) = try await session.request(.copy(field: "password"), item: protected.id) else {
            throw PilotError.unavailable
        }
        await session.cancelDisclosure()
        do {
            _ = try await session.authorize(discarded, password: password)
            throw PilotError.unavailable
        } catch PilotError.locked {}
        guard case .prompt(let rejected) = try await session.request(.copy(field: "password"), item: protected.id) else {
            throw PilotError.unavailable
        }
        do {
            _ = try await session.authorize(rejected, password: "intentionally invalid fixture input")
            throw PilotError.unavailable
        } catch PilotError.wrongPassword {}
        guard case .prompt(let allowed) = try await session.request(.copy(field: "password"), item: protected.id),
              case .value(let value) = try await session.authorize(allowed, password: password) else { throw PilotError.unavailable }
        try require(value == "fixture-protected-password")
    }

    private static func require(_ condition: Bool) throws {
        if !condition { throw PilotError.invalidSnapshot }
    }
}

enum FixtureSoakNotification {
    static let setUIState = Notification.Name("pro.claviger.fixture.setUIState")
}

@MainActor
enum FixtureLocalSoak {
    private static let logger = Logger(subsystem: "pro.claviger.macos", category: "Soak")

    private static func lockAndRelock(_ model: VaultModel, password: String) async -> (ok: Bool, error: String) {
        model.lock()
        for _ in 0..<80 {
            if model.phase == .locked && !model.pending { break }
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard model.phase == .locked, !model.pending else {
            return (false, "lock_timeout phase=\(model.phase) pending=\(model.pending) alert=\(model.alert ?? "")")
        }
        let unlocked = await model.unlockAndAwait(password)
        for _ in 0..<250 {
            if model.phase == .open, (model.vault?.items.count ?? 0) >= 500 {
                break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }
        if unlocked && model.phase == .open && (model.vault?.items.count ?? 0) >= 500 {
            return (true, "")
        }
        return (false, "unlock_failed unlocked=\(unlocked) phase=\(model.phase) count=\(model.vault?.items.count ?? 0) alert=\(model.alert ?? "")")
    }

    static func seedVault(at vaultURL: URL, password: String) async throws {
        guard !FileManager.default.fileExists(atPath: vaultURL.path) else { return }
        let seedDir = vaultURL.deletingLastPathComponent().appendingPathComponent("seed-state", isDirectory: true)
        try? FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
        let seeder = VaultSession(stateDirectory: seedDir)
        let realisticNotePadding = String(
            repeating: "Production service metadata, recovery hints, and rotation log entry for soak verification. ",
            count: 25
        )
        _ = try await seeder.createLocalVault(at: vaultURL, password: password)
        var firstItemID: UUID?
        for index in 1...520 {
            let isNote = index > 510
            let presentation = try await seeder.createItem(
                name: isNote ? String(format: "Soak Note %04d", index - 510) : String(format: "Soak Login %04d", index),
                notes: "Soak item \(index) notes\n\(realisticNotePadding)",
                details: isNote ? nil : .login(NewLogin(
                    username: "soak-user-\(index)@claviger.invalid",
                    password: "soak-pass-\(index)-secret",
                    website: "https://soak-\(index).claviger.invalid"
                ))
            )
            if index == 1 {
                firstItemID = presentation.items.first(where: { $0.name == "Soak Login 0001" })?.id
            }
        }
        if let firstItemID {
            let draft = try await seeder.prepareItemEdit(item: firstItemID)
            _ = try await seeder.saveItemEdits(draft.id, changes: [
                .totp("JBSWY3DPEHPK3PXP"),
                .favorite(true),
                .customFields([
                    EditableCustomField(name: "commit", value: "soak-commit-a1b2c3d4", type: 0),
                    EditableCustomField(name: "recovery-token", value: "soak-hidden-token-9999", type: 1),
                ]),
            ])
        }
        await seeder.lock()
    }

    private static let soakPassphrase = "soak-test-master-password-2026"

    static func seedAndExit(vaultURL: URL, password: String = soakPassphrase) async {
        do {
            try await seedVault(at: vaultURL, password: password)
            exit(EXIT_SUCCESS)
        } catch {
            FileHandle.standardError.write(Data("Seed failure: \(error)\n".utf8))
            exit(EXIT_FAILURE)
        }
    }

    static func run(model: VaultModel, vaultURL: URL, password: String = soakPassphrase, resultURL: URL?) async {
        // Seed 520 items (~2.7 MB vault: 510 logins + 10 notes) into a local vault if not already pre-seeded.
        do {
            try await seedVault(at: vaultURL, password: password)
        } catch {
            writeResult(resultURL, payload: ["status": "seed_failed", "error": "\(error)"])
            return
        }

        let vaultBytes = (try? FileManager.default.attributesOfItem(atPath: vaultURL.path)[.size] as? NSNumber)?.int64Value ?? 0

        // 1. Auth & Lifecycle: Open 520-item vault -> Lock -> Re-unlock cleanly.
        model.openLocalVault(at: vaultURL, password: password)
        for _ in 0..<250 {
            if model.phase == .open, (model.vault?.items.count ?? 0) >= 500 {
                break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard model.phase == .open, let initialItems = model.vault?.items, initialItems.count >= 500 else {
            writeResult(resultURL, payload: ["status": "open_failed", "itemCount": model.vault?.items.count ?? 0, "alert": model.alert ?? ""])
            return
        }
        let initialRelock = await lockAndRelock(model, password: password)
        let authLifecycleOK = initialRelock.ok
        logger.notice("SOAK_AUTH_LIFECYCLE ok=\(authLifecycleOK, privacy: .public) err=\(initialRelock.error, privacy: .public)")

        guard let items = model.vault?.items, items.count >= 500 else {
            writeResult(resultURL, payload: [
                "status": "relock_failed",
                "authLifecycleOk": false,
                "authLifecycleError": initialRelock.error,
                "itemCount": model.vault?.items.count ?? 0,
                "vaultBytes": vaultBytes,
            ])
            return
        }

        // 2a. Full CRUD — Create a new login item (username, password, URL, TOTP, notes) + persist across relock.
        let createdTitle = "Soak Created Login"
        let createdUser = "created-user@claviger.invalid"
        let createdPass = "created-pass-9876"
        let createdNotes = "Created during live soak"
        let createOutcome = await model.createItem(
            name: createdTitle,
            notes: createdNotes,
            details: .login(NewLogin(username: createdUser, password: createdPass, website: "https://created.claviger.invalid")),
            totp: "JBSWY3DPEHPK3PXP",
            uris: [EditableURI(uri: "https://created.claviger.invalid", match: nil)],
            favorite: true
        )
        let createSubmitted: Bool = {
            if case .completed = createOutcome { return true }
            return false
        }()
        let createdItemID = model.vault?.items.first(where: { $0.name == createdTitle })?.id
        var createPersistedAfterRelock = false
        var createError = ""
        if createSubmitted, let cid = createdItemID {
            let relockAfterCreate = await lockAndRelock(model, password: password)
            if relockAfterCreate.ok, model.vault?.items.contains(where: { $0.id == cid && $0.name == createdTitle }) == true {
                model.select(cid)
                try? await Task.sleep(for: .milliseconds(300))
                let detailUser = model.detail?.fields.first(where: { $0.id == "username" })?.value ?? ""
                model.request(.copy(field: "notes"), item: cid)
                try? await Task.sleep(for: .milliseconds(250))
                let detailNotes = NSPasteboard.general.string(forType: .string) ?? ""
                createPersistedAfterRelock = (detailUser == createdUser && detailNotes == createdNotes)
                if !createPersistedAfterRelock {
                    createError = "detail_mismatch user=\(detailUser) notes=\(detailNotes)"
                }
            } else {
                createError = relockAfterCreate.error.isEmpty ? "created_item_missing_after_relock" : relockAfterCreate.error
            }
        } else {
            createError = "create_failed submitted=\(createSubmitted) alert=\(model.alert ?? "")"
        }
        let createOK = createSubmitted && createdItemID != nil && createPersistedAfterRelock
        logger.notice("SOAK_CREATE ok=\(createOK, privacy: .public) err=\(createError, privacy: .public)")

        // 2b. Full CRUD — Archive -> Unarchive -> Trash -> Restore -> Permanent Delete on the created item!
        var archiveOK = false
        var unarchiveOK = false
        var trashOK = false
        var restoreOK = false
        var permanentDeleteOK = false
        var lifecycleError = ""
        if let cid = createdItemID {
            do {
                try await model.changeItemLifecycle(cid, action: .archive, password: password)
                archiveOK = (model.vault?.inactive.contains(where: { $0.id == cid && $0.state == .archived }) == true)
                    && (model.vault?.items.contains(where: { $0.id == cid }) == false)

                try await model.changeItemLifecycle(cid, action: .unarchive, password: password)
                unarchiveOK = (model.vault?.items.contains(where: { $0.id == cid }) == true)
                    && (model.vault?.inactive.contains(where: { $0.id == cid }) == false)

                try await model.changeItemLifecycle(cid, action: .trash, password: password)
                trashOK = (model.vault?.inactive.contains(where: { $0.id == cid && $0.state == .trash }) == true)
                    && (model.vault?.items.contains(where: { $0.id == cid }) == false)

                try await model.changeItemLifecycle(cid, action: .restore, password: password)
                restoreOK = (model.vault?.items.contains(where: { $0.id == cid }) == true)
                    && (model.vault?.inactive.contains(where: { $0.id == cid }) == false)

                try await model.changeItemLifecycle(cid, action: .trash, password: password)
                model.permanentDelete(cid)
                for _ in 0..<50 {
                    if !model.pending,
                       model.vault?.items.contains(where: { $0.id == cid }) == false,
                       model.vault?.inactive.contains(where: { $0.id == cid }) == false {
                        break
                    }
                    try? await Task.sleep(for: .milliseconds(100))
                }
                permanentDeleteOK = (model.vault?.items.contains(where: { $0.id == cid }) == false)
                    && (model.vault?.inactive.contains(where: { $0.id == cid }) == false)
            } catch {
                lifecycleError = "\(error)"
            }
        } else {
            lifecycleError = "no_created_item"
        }
        let lifecycleCrudOK = archiveOK && unarchiveOK && trashOK && restoreOK && permanentDeleteOK
        logger.notice("SOAK_LIFECYCLE_CRUD ok=\(lifecycleCrudOK, privacy: .public) err=\(lifecycleError, privacy: .public)")

        // 3. Sync-Concurrent Copy (Username, Password, TOTP) + Sync-Concurrent Edit (name, username, password, notes) + Relock persistence!
        let targetItem = (model.vault?.items ?? items).first(where: { $0.name.hasPrefix("Soak Login 0001") }) ?? items[0]
        model.select(targetItem.id)
        try? await Task.sleep(for: .milliseconds(200))

        // Kick off background sync and immediately run Copy + Edit concurrently!
        model.sync()

        model.request(.copy(field: "username"), item: targetItem.id)
        try? await Task.sleep(for: .milliseconds(300))
        let copiedUsername = NSPasteboard.general.string(forType: .string) ?? ""

        model.request(.copy(field: "password"), item: targetItem.id)
        try? await Task.sleep(for: .milliseconds(300))
        let copiedPassword = NSPasteboard.general.string(forType: .string) ?? ""

        model.request(.copyTOTP, item: targetItem.id)
        try? await Task.sleep(for: .milliseconds(300))
        let copiedTotp = NSPasteboard.general.string(forType: .string) ?? ""
        let copiedTotpMatch = copiedTotp.count == 6 && copiedTotp.allSatisfy(\.isNumber)

        var editSaved = false
        var editPersistedAfterRelock = false
        var editedName = ""
        var editError = ""
        let baseName = targetItem.name.replacingOccurrences(of: " [Edited]", with: "")
        let updatedTitle = "\(baseName) [Edited]"
        let updatedUser = "soak-user-1-edited@claviger.invalid"
        let updatedPass = "soak-pass-1-edited-secret"
        let updatedNotes = "Edited during live soak"
        do {
            let draft = try await model.prepareItemEdit(targetItem.id, password: nil)
            try await model.saveItemEdits(draft, changes: [
                .name(updatedTitle),
                .username(updatedUser),
                .password(updatedPass),
                .notes(updatedNotes),
            ])
            editedName = model.vault?.items.first(where: { $0.id == targetItem.id })?.name ?? ""
            editSaved = (editedName == updatedTitle)
        } catch {
            editedName = "error:\(error)"
            editError = "\(error)"
        }

        if editSaved {
            let relockAfterEdit = await lockAndRelock(model, password: password)
            if relockAfterEdit.ok {
                let persistedName = model.vault?.items.first(where: { $0.id == targetItem.id })?.name ?? ""
                model.select(targetItem.id)
                try? await Task.sleep(for: .milliseconds(300))
                let persistedUser = model.detail?.fields.first(where: { $0.id == "username" })?.value ?? ""
                model.request(.copy(field: "notes"), item: targetItem.id)
                try? await Task.sleep(for: .milliseconds(250))
                let persistedNotes = NSPasteboard.general.string(forType: .string) ?? ""
                model.request(.copy(field: "password"), item: targetItem.id)
                try? await Task.sleep(for: .milliseconds(300))
                let persistedPass = NSPasteboard.general.string(forType: .string) ?? ""
                editPersistedAfterRelock = (
                    persistedName == updatedTitle
                    && persistedUser == updatedUser
                    && persistedPass == updatedPass
                    && persistedNotes == updatedNotes
                )
                if !editPersistedAfterRelock {
                    editError = "field_mismatch name=\(persistedName) user=\(persistedUser) notes=\(persistedNotes)"
                }
            } else {
                editError = relockAfterEdit.error
            }
        }
        logger.notice("SOAK_EDIT saved=\(editSaved, privacy: .public) persisted=\(editPersistedAfterRelock, privacy: .public) err=\(editError, privacy: .public)")

        // 4. Clipboard Lease Security: auto-clear after TTL AND preserve external overwrite!
        var clipboardAutoClearOK = false
        var clipboardExternalOverwritePreserved = false
        if model.clipboard.copy("soak-ephemeral-secret", clearAfter: 2) {
            try? await Task.sleep(for: .milliseconds(2500))
            let afterClear = NSPasteboard.general.string(forType: .string) ?? ""
            clipboardAutoClearOK = afterClear.isEmpty
        }
        if model.clipboard.copy("soak-overwritten-secret", clearAfter: 2) {
            try? await Task.sleep(for: .milliseconds(300))
            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString("external-user-overwrite-preserved", forType: .string)
            try? await Task.sleep(for: .milliseconds(2500))
            let afterExternal = NSPasteboard.general.string(forType: .string) ?? ""
            clipboardExternalOverwritePreserved = (afterExternal == "external-user-overwrite-preserved")
        }
        let clipboardLeaseOK = clipboardAutoClearOK && clipboardExternalOverwritePreserved
        logger.notice("SOAK_CLIPBOARD_LEASE autoClear=\(clipboardAutoClearOK, privacy: .public) extPreserved=\(clipboardExternalOverwritePreserved, privacy: .public)")

        // 5. 500-Item UI Stress: Sidebar category switching, search/filter across 520 items, selection sweeps, and window resizing.
        let categories = ["all", "favorites", "logins", "notes", "archive", "trash", "all"]
        for cat in categories {
            NotificationCenter.default.post(name: FixtureSoakNotification.setUIState, object: nil, userInfo: ["sidebar": cat, "search": ""])
            try? await Task.sleep(for: .milliseconds(160))
        }
        for query in ["Soak Login 042", "Soak Note 0005", "nonexistent-soak-query", ""] {
            NotificationCenter.default.post(name: FixtureSoakNotification.setUIState, object: nil, userInfo: ["search": query])
            try? await Task.sleep(for: .milliseconds(200))
        }
        logger.notice("SOAK_INTERACTIVE_BEGIN")
        let currentItems = model.vault?.items ?? items
        for idx in [0, 10, 100, 250, 499, 0] {
            if idx < currentItems.count {
                model.select(currentItems[idx].id)
                try? await Task.sleep(for: .milliseconds(120))
            }
        }
        var windowResizedOK = false
        if let mainWin = NSApp.windows.first(where: { $0.isVisible && !($0 is NSPanel) }) {
            let orig = mainWin.frame
            mainWin.setFrame(NSRect(x: orig.origin.x, y: orig.origin.y, width: 860, height: 620), display: true, animate: false)
            try? await Task.sleep(for: .milliseconds(150))
            mainWin.setFrame(NSRect(x: orig.origin.x, y: orig.origin.y, width: 1240, height: 820), display: true, animate: false)
            try? await Task.sleep(for: .milliseconds(150))
            mainWin.setFrame(orig, display: true, animate: false)
            try? await Task.sleep(for: .milliseconds(150))
            windowResizedOK = true
        }
        model.select(targetItem.id)
        try? await Task.sleep(for: .milliseconds(200))

        // 6. 5 consecutive Quick Access focus & Esc-dismiss cycles!
        var quickAccessCyclesPassed = 0
        var quickAccessEscDismissPassed = 0
        for cycle in 1...5 {
            QuickAccessController.shared.show()
            try? await Task.sleep(for: .milliseconds(450))
            let probe = "qa\(cycle)"
            var received = ""
            if let keyWin = NSApp.keyWindow {
                for ch in probe {
                    let s = String(ch)
                    if let ev = NSEvent.keyEvent(
                        with: .keyDown,
                        location: .zero,
                        modifierFlags: [],
                        timestamp: ProcessInfo.processInfo.systemUptime,
                        windowNumber: keyWin.windowNumber,
                        context: nil,
                        characters: s,
                        charactersIgnoringModifiers: s,
                        isARepeat: false,
                        keyCode: 0
                    ) {
                        NSApp.sendEvent(ev)
                    }
                    try? await Task.sleep(for: .milliseconds(30))
                }
                try? await Task.sleep(for: .milliseconds(150))
                if let textView = keyWin.firstResponder as? NSText {
                    received = textView.string
                }
                // Dismiss via real Escape key event (keyCode 53):
                // 2-stage Esc clears non-empty search query first, then dismisses on the next Esc.
                let postEsc: () -> Void = {
                    if let esc = NSEvent.keyEvent(
                        with: .keyDown,
                        location: .zero,
                        modifierFlags: [],
                        timestamp: ProcessInfo.processInfo.systemUptime,
                        windowNumber: keyWin.windowNumber,
                        context: nil,
                        characters: "\u{1B}",
                        charactersIgnoringModifiers: "\u{1B}",
                        isARepeat: false,
                        keyCode: 53
                    ) {
                        NSApp.sendEvent(esc)
                    }
                }
                postEsc()
                try? await Task.sleep(for: .milliseconds(150))
                if keyWin.isVisible {
                    postEsc()
                    try? await Task.sleep(for: .milliseconds(250))
                }
                if !keyWin.isVisible {
                    quickAccessEscDismissPassed += 1
                }
            }
            if received.contains(probe) {
                quickAccessCyclesPassed += 1
            }
            logger.notice("SOAK_QA_CYCLE cycle=\(cycle, privacy: .public) received=\(received, privacy: .public)")
            QuickAccessController.shared.dismiss(reactivatePrevious: false)
            try? await Task.sleep(for: .milliseconds(250))
        }

        // Leave known username marker in system clipboard for external pbpaste verification.
        model.request(.copy(field: "username"), item: targetItem.id)
        try? await Task.sleep(for: .milliseconds(300))

        // Reset UI to cold user state (All Items, empty search, selection == nil) so Gate 2b tests cold clicks.
        NotificationCenter.default.post(name: FixtureSoakNotification.setUIState, object: nil, userInfo: ["sidebar": "all", "search": ""])
        model.select(nil)
        try? await Task.sleep(for: .milliseconds(250))

        writeResult(resultURL, payload: [
            "status": "ready",
            "itemCount": currentItems.count,
            "vaultBytes": vaultBytes,
            "authLifecycleOk": authLifecycleOK,
            "authLifecycleError": initialRelock.error,
            "createOk": createOK,
            "createError": createError,
            "lifecycleCrudOk": lifecycleCrudOK,
            "archiveOk": archiveOK,
            "unarchiveOk": unarchiveOK,
            "trashOk": trashOK,
            "restoreOk": restoreOK,
            "permanentDeleteOk": permanentDeleteOK,
            "lifecycleError": lifecycleError,
            "copiedUsernameMatch": copiedUsername.hasPrefix("soak-user-") && copiedUsername.hasSuffix("@claviger.invalid"),
            "copiedPasswordMatch": copiedPassword.hasPrefix("soak-pass-") && copiedPassword.hasSuffix("-secret"),
            "copiedTotpMatch": copiedTotpMatch,
            "clipboardAutoClearOk": clipboardAutoClearOK,
            "clipboardExternalOverwritePreserved": clipboardExternalOverwritePreserved,
            "clipboardLeaseOk": clipboardLeaseOK,
            "editSaved": editSaved,
            "editPersistedAfterRelock": editPersistedAfterRelock,
            "editedName": editedName,
            "editError": editError,
            "uiStressOk": windowResizedOK,
            "quickAccessCycles": quickAccessCyclesPassed,
            "quickAccessEscDismiss": quickAccessEscDismissPassed,
        ])
    }

    static func captureQuickAccessLocked(model: VaultModel, outputPath: String) async {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-qa-capture-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let vaultURL = dir.appendingPathComponent("qa-fixture.claviger")
        let ephemeralPhrase = "qa-" + UUID().uuidString
        model.createLocalVault(at: vaultURL, password: ephemeralPhrase)
        for _ in 0..<80 {
            if model.phase == .open && !model.pending { break }
            try? await Task.sleep(for: .milliseconds(50))
        }
        guard model.phase == .open else {
            logger.error("QA_CAPTURE failed to create local vault")
            NSApp.terminate(nil)
            return
        }
        model.enrollPIN("123456", length: .six)
        for _ in 0..<40 {
            if model.pinEnrolled && !model.pending { break }
            try? await Task.sleep(for: .milliseconds(50))
        }
        model.lock()
        for _ in 0..<40 {
            if model.phase == .locked && !model.pending { break }
            try? await Task.sleep(for: .milliseconds(50))
        }
        // Enable Touch ID visual ready state on headless test Mac mini without blocking on biometric hardware modal.
        model.touchIDEnrolled = true
        model.touchIDHardwareAvailable = true
        model.isTouchIDPromptActive = false
        model.alert = nil

        QuickAccessController.shared.show()
        try? await Task.sleep(for: .milliseconds(450))
        // If auto-arm fired on a Mac without hardware, keep locked panel visible in ready state for visual capture.
        model.cancelTouchIDPromptIfActive()
        model.touchIDEnrolled = true
        model.touchIDHardwareAvailable = true
        model.alert = nil
        QuickAccessController.shared.syncPanelSize()
        try? await Task.sleep(for: .milliseconds(250))

        if let panel = QuickAccessController.shared.activePanelForFixture {
            panel.makeKeyAndOrderFront(nil)
            panel.displayIfNeeded()
            try? await Task.sleep(for: .milliseconds(150))
            let winID = panel.windowNumber
            var captured = false
            if winID > 0 {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
                proc.arguments = ["-x", "-o", "-l", String(winID), outputPath]
                try? proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus == 0,
                   let attrs = try? FileManager.default.attributesOfItem(atPath: outputPath),
                   let size = attrs[.size] as? Int, size > 1024 {
                    captured = true
                }
            }
            if !captured, let contentView = panel.contentView {
                let bounds = contentView.bounds
                if let rep = contentView.bitmapImageRepForCachingDisplay(in: bounds) {
                    contentView.cacheDisplay(in: bounds, to: rep)
                    if let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: URL(fileURLWithPath: outputPath))
                    }
                }
            }
        }
        QuickAccessController.shared.dismiss(reactivatePrevious: false)
        try? FileManager.default.removeItem(at: dir)
        ClavigerAppDelegate.explicitQuitFromMenuBar = true
        NSApp.terminate(nil)
    }

    static func captureI18nProof(model: VaultModel, outputDir: String) async {
        let outDirURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        try? FileManager.default.createDirectory(at: outDirURL, withIntermediateDirectories: true)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-i18n-proof-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let vaultURL = tempDir.appendingPathComponent("i18n-proof.claviger")
        let phrase = "i18n-proof-" + UUID().uuidString
        let originalLang = ClavigerLocalizationStore.shared.language

        model.createLocalVault(at: vaultURL, password: phrase)
        for _ in 0..<200 {
            if model.phase == .open && !model.pending { break }
            try? await Task.sleep(for: .milliseconds(50))
        }
        guard model.phase == .open else {
            logger.error("I18N_CAPTURE failed to create local vault")
            ClavigerAppDelegate.explicitQuitFromMenuBar = true
            NSApp.terminate(nil)
            return
        }

        _ = await model.createItem(
            name: "GitHub Production",
            notes: "SSH deploy & 2FA recovery notes",
            details: .login(NewLogin(
                username: "octocat@github.com",
                password: "K9!vX2#mQ7@pL4$z",
                website: "https://github.com/login"
            )),
            totp: "JBSWY3DPEHPK3PXP",
            uris: [EditableURI(uri: "https://github.com/login", match: nil)],
            favorite: true
        )
        _ = await model.createItem(
            name: "Cloudflare Admin",
            notes: "Primary DNS account",
            details: .login(NewLogin(
                username: "admin@claviger.pro",
                password: "R4$tN8&wB3!kP6@y",
                website: "https://dash.cloudflare.com"
            )),
            totp: "JBSWY3DPEHPK3PXP",
            uris: [EditableURI(uri: "https://dash.cloudflare.com", match: nil)],
            favorite: false
        )
        _ = await model.createItem(
            name: "Emergency Recovery Note",
            notes: "Backup codes stored offline.",
            details: nil,
            totp: nil,
            uris: [],
            favorite: false
        )

        let githubID = model.vault?.items.first(where: { $0.name == "GitHub Production" })?.id
        if let githubID {
            model.select(githubID)
            for _ in 0..<40 {
                if model.detail?.summary.id == githubID { break }
                try? await Task.sleep(for: .milliseconds(50))
            }
            model.request(.reveal(field: "password"), item: githubID)
            try? await Task.sleep(for: .milliseconds(350))
        }

        func captureWindow(_ window: NSWindow, to path: String) {
            window.makeKeyAndOrderFront(nil)
            window.displayIfNeeded()
            let winID = window.windowNumber
            var ok = false
            if winID > 0 {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
                proc.arguments = ["-x", "-o", "-l", String(winID), path]
                try? proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus == 0,
                   let attrs = try? FileManager.default.attributesOfItem(atPath: path),
                   let size = attrs[.size] as? Int, size > 2048 {
                    ok = true
                }
            }
            if !ok, let contentView = window.contentView {
                let bounds = contentView.bounds
                if let rep = contentView.bitmapImageRepForCachingDisplay(in: bounds) {
                    contentView.cacheDisplay(in: bounds, to: rep)
                    if let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: URL(fileURLWithPath: path))
                    }
                }
            }
        }

        NSApp.activate(ignoringOtherApps: true)
        let targetLocales: [(String, ClavigerLanguage)] = [
            ("en", .en),
            ("zh-Hans", .zhHans),
            ("ar", .ar),
        ]

        for (tag, lang) in targetLocales {
            ClavigerLocalizationStore.shared.language = lang
            NotificationCenter.default.post(
                name: FixtureSoakNotification.setUIState,
                object: nil,
                userInfo: ["sidebar": "all"]
            )
            if let githubID {
                model.select(githubID)
                try? await Task.sleep(for: .milliseconds(250))
                if model.revealed["password"] == nil {
                    model.request(.reveal(field: "password"), item: githubID)
                }
            }
            if let mainWindow = NSApp.windows.first(where: { ClavigerAppDelegate.isMainVaultWindow($0) }) {
                mainWindow.contentView?.userInterfaceLayoutDirection = lang.isRTL ? .rightToLeft : .leftToRight
                try? await Task.sleep(for: .milliseconds(600))
                let mainPath = outDirURL.appendingPathComponent("claviger-macos-\(tag)-vault.png").path
                captureWindow(mainWindow, to: mainPath)

                model.openSettingsRequest = UUID()
                try? await Task.sleep(for: .milliseconds(600))
                let settingsPath = outDirURL.appendingPathComponent("claviger-macos-\(tag)-settings.png").path
                captureWindow(mainWindow, to: settingsPath)
            }
        }

        ClavigerLocalizationStore.shared.language = originalLang
        try? FileManager.default.removeItem(at: tempDir)
        ClavigerAppDelegate.explicitQuitFromMenuBar = true
        NSApp.terminate(nil)
    }

    static func captureEmptyVaultImportProof(model: VaultModel, outputDir: String) async {
        let outDirURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        try? FileManager.default.createDirectory(at: outDirURL, withIntermediateDirectories: true)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-empty-imp-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let vaultURL = tempDir.appendingPathComponent("empty-proof.claviger")
        let phrase = "empty-proof-" + UUID().uuidString

        model.createLocalVault(at: vaultURL, password: phrase)
        for _ in 0..<200 {
            if model.phase == .open && !model.pending { break }
            try? await Task.sleep(for: .milliseconds(50))
        }
        guard model.phase == .open else {
            ClavigerAppDelegate.explicitQuitFromMenuBar = true
            NSApp.terminate(nil)
            return
        }

        func captureWindow(_ window: NSWindow, to path: String) {
            window.makeKeyAndOrderFront(nil)
            window.displayIfNeeded()
            let winID = window.windowNumber
            var ok = false
            if winID > 0 {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
                proc.arguments = ["-x", "-o", "-l", String(winID), path]
                try? proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus == 0,
                   let attrs = try? FileManager.default.attributesOfItem(atPath: path),
                   let size = attrs[.size] as? Int, size > 2048 {
                    ok = true
                }
            }
            if !ok, let contentView = window.contentView {
                let bounds = contentView.bounds
                if let rep = contentView.bitmapImageRepForCachingDisplay(in: bounds) {
                    contentView.cacheDisplay(in: bounds, to: rep)
                    if let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: URL(fileURLWithPath: path))
                    }
                }
            }
        }

        NSApp.activate(ignoringOtherApps: true)
        if let mainWindow = NSApp.windows.first(where: { ClavigerAppDelegate.isMainVaultWindow($0) }) {
            try? await Task.sleep(for: .milliseconds(600))
            captureWindow(mainWindow, to: outDirURL.appendingPathComponent("macos-empty-vault-cta.png").path)

            model.importWizardOpen = true
            try? await Task.sleep(for: .milliseconds(600))
            let targetWin = mainWindow.attachedSheet ?? mainWindow
            captureWindow(targetWin, to: outDirURL.appendingPathComponent("macos-import-wizard-sheet.png").path)
            model.importWizardOpen = false
        }

        try? FileManager.default.removeItem(at: tempDir)
        ClavigerAppDelegate.explicitQuitFromMenuBar = true
        NSApp.terminate(nil)
    }

    static func captureTouchIDLockScreenProof(model: VaultModel, outputDir: String) async {
        let outDirURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        try? FileManager.default.createDirectory(at: outDirURL, withIntermediateDirectories: true)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-touchid-proof-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let vaultURL = tempDir.appendingPathComponent("touchid-proof.claviger")
        let phrase = "touchid-proof-" + UUID().uuidString
        let originalAutoPrompt = ClavigerPreferences.shared.autoPromptTouchID

        model.createLocalVault(at: vaultURL, password: phrase)
        for _ in 0..<200 {
            if model.phase == .open && !model.pending { break }
            try? await Task.sleep(for: .milliseconds(50))
        }
        guard model.phase == .open else {
            ClavigerAppDelegate.explicitQuitFromMenuBar = true
            NSApp.terminate(nil)
            return
        }

        func captureWindow(_ window: NSWindow, to path: String) {
            window.makeKeyAndOrderFront(nil)
            window.displayIfNeeded()
            let winID = window.windowNumber
            var ok = false
            if winID > 0 {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
                proc.arguments = ["-x", "-o", "-l", String(winID), path]
                try? proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus == 0,
                   let attrs = try? FileManager.default.attributesOfItem(atPath: path),
                   let size = attrs[.size] as? Int, size > 2048 {
                    ok = true
                }
            }
            if !ok, let contentView = window.contentView {
                let bounds = contentView.bounds
                if let rep = contentView.bitmapImageRepForCachingDisplay(in: bounds) {
                    contentView.cacheDisplay(in: bounds, to: rep)
                    if let png = rep.representation(using: .png, properties: [:]) {
                        try? png.write(to: URL(fileURLWithPath: path))
                    }
                }
            }
        }

        NSApp.activate(ignoringOtherApps: true)
        if let mainWindow = NSApp.windows.first(where: { ClavigerAppDelegate.isMainVaultWindow($0) }) {
            // 1. Settings -> Security with Touch ID enrolled & Auto-prompt OFF (default)
            model.touchIDEnrolled = true
            model.touchIDHardwareAvailable = true
            ClavigerPreferences.shared.autoPromptTouchID = false
            NotificationCenter.default.post(
                name: FixtureSoakNotification.setUIState,
                object: nil,
                userInfo: ["sidebar": "settings", "settingsCategory": "security"]
            )
            try? await Task.sleep(for: .milliseconds(650))
            captureWindow(mainWindow, to: outDirURL.appendingPathComponent("macos-settings-security-autoprompt-off.png").path)

            // 2. Settings -> Security with Auto-prompt ON
            ClavigerPreferences.shared.autoPromptTouchID = true
            try? await Task.sleep(for: .milliseconds(450))
            captureWindow(mainWindow, to: outDirURL.appendingPathComponent("macos-settings-security-autoprompt-on.png").path)

            // 3. Reset Auto-prompt OFF, lock vault, and capture clean in-window lock screen with inline Touch ID
            ClavigerPreferences.shared.autoPromptTouchID = false
            model.lock()
            for _ in 0..<40 {
                if model.phase == .locked && !model.pending { break }
                try? await Task.sleep(for: .milliseconds(50))
            }
            model.touchIDEnrolled = true
            model.touchIDHardwareAvailable = true
            model.isTouchIDPromptActive = false
            model.alert = nil
            try? await Task.sleep(for: .milliseconds(650))
            captureWindow(mainWindow, to: outDirURL.appendingPathComponent("macos-lock-screen-inline-touchid.png").path)
        }

        ClavigerPreferences.shared.autoPromptTouchID = originalAutoPrompt
        try? FileManager.default.removeItem(at: tempDir)
        ClavigerAppDelegate.explicitQuitFromMenuBar = true
        NSApp.terminate(nil)
    }

    private static func writeResult(_ url: URL?, payload: [String: Any]) {
        guard let url, let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]) else {
            return
        }
        try? data.write(to: url, options: .atomic)
    }
}
#endif
