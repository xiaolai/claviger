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

    var body: some View {
        Section("SSH Key") {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button("Generate Ed25519", systemImage: "key.badge.plus") {
                    generateKey(.ed25519)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("GenerateSSHEd25519Button")

                Button("Generate ECDSA P-256", systemImage: "key") {
                    generateKey(.ecdsaP256)
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("GenerateSSHEcdsaButton")

                Button("Import OpenSSH Key…", systemImage: "square.and.arrow.down") {
                    importKeyFile()
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("ImportOpenSSHKeyButton")
            }

            if !fingerprint.isEmpty {
                LabeledContent("Fingerprint") {
                    Text(fingerprint)
                        .font(.callout.monospaced())
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .accessibilityIdentifier("SSHKeyFingerprintRow")
            }

            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                TextField("Public Key (ssh-ed25519 / ecdsa-sha2-nistp256)", text: $publicKey)
                    .font(.callout.monospaced())
                if !publicKey.isEmpty {
                    Button(copiedPublicKey ? "Copied" : "Copy", systemImage: copiedPublicKey ? "checkmark" : "doc.on.doc") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(publicKey, forType: .string)
                        copiedPublicKey = true
                        Task {
                            try? await Task.sleep(for: .seconds(1.8))
                            copiedPublicKey = false
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                HStack {
                    Text("Private Key")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(showPrivateKey ? "Hide" : "Reveal", systemImage: showPrivateKey ? "eye.slash" : "eye") {
                        showPrivateKey.toggle()
                    }
                    .buttonStyle(.borderless)
                    .controlSize(.small)
                }
                if showPrivateKey {
                    TextField("OpenSSH Private Key", text: $privateKey, axis: .vertical)
                        .font(.callout.monospaced())
                        .lineLimit(ClavigerMetrics.Control.notesMinLines...ClavigerMetrics.Control.notesMaxLines)
                        .onChange(of: privateKey) {
                            refreshInspectionFromPrivateKey()
                        }
                } else {
                    SecureField("OpenSSH Private Key", text: $privateKey)
                        .font(.callout.monospaced())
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
            statusMessage = "Generated \(algorithm.displayName) key (\(generated.keyFingerprint))."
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
        panel.prompt = "Import SSH Key"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            let inspected = try SSHKeySupport.inspect(text)
            if text.contains("PRIVATE KEY") {
                privateKey = text
            }
            publicKey = inspected.publicKey
            fingerprint = inspected.keyFingerprint
            statusMessage = "Imported \(inspected.keyType) key (\(inspected.keyFingerprint))."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func refreshInspectionFromPrivateKey() {
        let trimmed = privateKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let inspected = try? SSHKeySupport.inspect(trimmed) else { return }
        if publicKey.isEmpty { publicKey = inspected.publicKey }
        fingerprint = inspected.keyFingerprint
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
                Section("Local Vault File (.claviger)") {
                    HStack {
                        Label(vaultURL?.lastPathComponent ?? "No vault selected", systemImage: "lock.doc")
                            .foregroundStyle(vaultURL == nil ? .secondary : .primary)
                            .lineLimit(1)
                        Spacer()
                        Button("Choose Vault…") {
                            let panel = NSOpenPanel()
                            panel.canChooseDirectories = false
                            panel.allowsMultipleSelection = false
                            panel.prompt = "Select Vault"
                            if panel.runModal() == .OK {
                                vaultURL = panel.url
                            }
                        }
                    }

                    HStack {
                        Label(keyfileURL?.lastPathComponent ?? "No keyfile (optional)", systemImage: "key.horizontal")
                            .foregroundStyle(keyfileURL == nil ? .secondary : .primary)
                            .lineLimit(1)
                        Spacer()
                        if keyfileURL != nil {
                            Button("Clear") { keyfileURL = nil }
                                .buttonStyle(.borderless)
                        }
                        Button("Choose Keyfile…") {
                            let panel = NSOpenPanel()
                            panel.canChooseDirectories = false
                            panel.allowsMultipleSelection = false
                            panel.prompt = "Select Keyfile"
                            if panel.runModal() == .OK {
                                keyfileURL = panel.url
                            }
                        }
                    }

                    SecureField("Vault Master Password", text: $password)
                        .onSubmit { mount() }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Mount Local Vault")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(mounting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(mounting ? "Mounting…" : "Mount Vault", action: mount)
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
