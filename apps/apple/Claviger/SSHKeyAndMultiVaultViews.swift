import AppKit
import ClavigerCore
import SwiftUI
import UniformTypeIdentifiers

/// Reusable SSH Key (`ItemKind.sshKey`, type 5) editor section for `NewItemSheet` and `EditItemSheet`.
struct SSHKeyEditorSection: View {
    @Binding var privateKey: String
    @Binding var publicKey: String
    @Binding var fingerprint: String
    let itemName: String
    @State private var showPrivateKey = false
    @State private var statusMessage: String?
    @State private var errorMessage: String?
    @State private var copiedPublicKey = false
    @State private var copyResetTask: Task<Void, Never>?

    var body: some View {
        Section(L10n("item.kind.ssh_key")) {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button(L10n("ssh.generate_ed25519"), systemImage: "key.badge.plus") {
                    generateKey(.ed25519)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("GenerateSSHEd25519Button")

                Button(L10n("ssh.generate_ecdsa"), systemImage: "key") {
                    generateKey(.ecdsaP256)
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("GenerateSSHEcdsaButton")

                Button(L10n("ssh.import_openssh"), systemImage: "square.and.arrow.down") {
                    importKeyFile()
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("ImportOpenSSHKeyButton")
            }

            if !fingerprint.isEmpty {
                LabeledContent(L10n("editor.template.fingerprint")) {
                    Text(fingerprint)
                        .font(.callout.monospaced())
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .clavigerLTRData()
                }
                .accessibilityIdentifier("SSHKeyFingerprintRow")
            }

            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                TextField(L10n("ssh.public_key_placeholder"), text: $publicKey)
                    .font(.callout.monospaced())
                    .clavigerLTRData()
                    .onChange(of: publicKey) {
                        if privateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            refreshInspectionFromPrivateKey()
                        }
                    }
                if !publicKey.isEmpty {
                    Button(copiedPublicKey ? L10n("common.copied") : L10n("common.copy"), systemImage: copiedPublicKey ? "checkmark" : "doc.on.doc") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(publicKey, forType: .string)
                        copiedPublicKey = true
                        copyResetTask?.cancel()
                        copyResetTask = Task {
                            try? await Task.sleep(for: .seconds(1.8))
                            guard !Task.isCancelled else { return }
                            copiedPublicKey = false
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                HStack {
                    Text(L10n("editor.template.private_key"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(showPrivateKey ? L10n("common.hide") : L10n("common.reveal"), systemImage: showPrivateKey ? "eye.slash" : "eye") {
                        showPrivateKey.toggle()
                    }
                    .buttonStyle(.borderless)
                    .controlSize(.small)
                }
                if showPrivateKey {
                    TextField(L10n("ssh.private_key_placeholder"), text: $privateKey, axis: .vertical)
                        .font(.callout.monospaced())
                        .clavigerLTRData()
                        .lineLimit(ClavigerMetrics.Control.notesMinLines...ClavigerMetrics.Control.notesMaxLines)
                        .onChange(of: privateKey) {
                            refreshInspectionFromPrivateKey()
                        }
                } else {
                    SecureField(L10n("ssh.private_key_placeholder"), text: $privateKey)
                        .font(.callout.monospaced())
                        .clavigerLTRData()
                        .onChange(of: privateKey) {
                            refreshInspectionFromPrivateKey()
                        }
                }
            }

            if let statusMessage {
                Label(statusMessage, systemImage: "checkmark.circle")
                    .font(.caption)
                    .foregroundStyle(.green)
            }
            if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
            copiedPublicKey = false
        }
    }

    private func generateKey(_ algorithm: SSHKeyAlgorithm) {
        errorMessage = nil
        statusMessage = nil
        do {
            let comment = itemName.trimmingCharacters(in: .whitespacesAndNewlines)
            let generated = try SSHKeySupport.generate(algorithm: algorithm, comment: comment)
            privateKey = generated.privateKey
            publicKey = generated.publicKey
            fingerprint = generated.keyFingerprint
            statusMessage = L10n("ssh.generated_fmt", algorithm.displayName, generated.keyFingerprint)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func importKeyFile() {
        errorMessage = nil
        statusMessage = nil
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.prompt = L10n("ssh.import_prompt")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            let inspected = try SSHKeySupport.inspect(text)
            if text.contains("PRIVATE KEY") {
                privateKey = text
            }
            publicKey = inspected.publicKey
            fingerprint = inspected.keyFingerprint
            statusMessage = L10n("ssh.imported_fmt", inspected.keyType, inspected.keyFingerprint)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func refreshInspectionFromPrivateKey() {
        let trimmedPrivate = privateKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedPrivate.isEmpty {
            guard let inspected = try? SSHKeySupport.inspect(trimmedPrivate) else { return }
            if publicKey.isEmpty { publicKey = inspected.publicKey }
            fingerprint = inspected.keyFingerprint
            return
        }
        let trimmedPublic = publicKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedPublic.isEmpty, let inspected = try? SSHKeySupport.inspect(trimmedPublic) {
            fingerprint = inspected.keyFingerprint
        } else {
            fingerprint = ""
        }
    }
}

/// Sheet for mounting an additional local `.claviger` vault into the Multi-Vault Workspace (`All Vaults`).
struct MountLocalVaultSheet: View {
    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    @State private var vaultURL: URL?
    @State private var keyfileURL: URL?
    @State private var password = ""
    @State private var mounting = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.red)
                    }
                }
                Section(L10n("mount.section")) {
                    HStack {
                        Label(vaultURL?.lastPathComponent ?? L10n("mount.none_selected"), systemImage: "lock.doc")
                            .foregroundStyle(vaultURL == nil ? .secondary : .primary)
                            .lineLimit(1)
                        Spacer()
                        Button(L10n("mount.choose_vault")) {
                            let panel = NSOpenPanel()
                            panel.canChooseDirectories = false
                            panel.allowsMultipleSelection = false
                            panel.prompt = L10n("mount.select_vault")
                            if panel.runModal() == .OK {
                                vaultURL = panel.url
                            }
                        }
                    }

                    HStack {
                        Label(keyfileURL?.lastPathComponent ?? L10n("mount.no_keyfile"), systemImage: "key.horizontal")
                            .foregroundStyle(keyfileURL == nil ? .secondary : .primary)
                            .lineLimit(1)
                        Spacer()
                        if keyfileURL != nil {
                            Button(L10n("common.clear")) { keyfileURL = nil }
                                .buttonStyle(.borderless)
                        }
                        Button(L10n("mount.choose_keyfile")) {
                            let panel = NSOpenPanel()
                            panel.canChooseDirectories = false
                            panel.allowsMultipleSelection = false
                            panel.prompt = L10n("mount.select_keyfile")
                            if panel.runModal() == .OK {
                                keyfileURL = panel.url
                            }
                        }
                    }

                    SecureField(L10n("mount.master_password"), text: $password)
                        .onSubmit { mount() }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(L10n("mount.title"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel")) { dismiss() }
                        .disabled(mounting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(mounting ? L10n("mount.mounting") : L10n("mount.button"), action: mount)
                        .buttonStyle(.borderedProminent)
                        .disabled(vaultURL == nil || password.isEmpty || mounting)
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.healthMinWidth,
            idealWidth: ClavigerMetrics.Sheet.healthIdealWidth,
            minHeight: ClavigerMetrics.Sheet.attachmentProofMinHeight,
            idealHeight: ClavigerMetrics.Sheet.attachmentProofIdealHeight
        )
    }

    private func mount() {
        guard let vaultURL, !password.isEmpty, !mounting else { return }
        mounting = true
        errorMessage = nil
        let pw = password
        let kf = keyfileURL
        Task {
            defer { mounting = false }
            do {
                try await model.mountLocalVault(url: vaultURL, password: pw, keyfileURL: kf)
                password = ""
                dismiss()
            } catch {
                errorMessage = (error as? PilotError)?.errorDescription ?? error.localizedDescription
            }
        }
    }
}
