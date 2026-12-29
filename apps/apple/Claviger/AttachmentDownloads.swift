import AppKit
import ClavigerCore
import SwiftUI

struct AttachmentDownloads: View {
    let detail: ItemDetail
    let model: VaultModel
    var onAttachmentChanged: (() async -> Void)? = nil
    @State private var proof: ProofRequest?
    @State private var writeState = AttachmentWriteState.unavailable
    @State private var confirmDiscard = false

    private enum ProofRequest: Identifiable {
        case download(SaveRequest)
        case write(WriteRequest)

        var id: UUID {
            switch self {
            case .download(let request): request.id
            case .write(let request): request.id
            }
        }

        var label: String {
            switch self {
            case .download: L10n("attachments.save_title")
            case .write(let request): request.label
            }
        }
    }

    private struct WriteRequest {
        let id = UUID()
        let item: UUID
        let vaultID: UUID?
        let selectedAt: UInt64
        let change: AttachmentChange
        let label: String
    }

    private struct Selection: Equatable {
        let vaultID: UUID?
        let item: UUID
        let generation: Int
    }

    private struct SaveRequest: Identifiable {
        let id = UUID()
        let attachment: VaultAttachment
        let item: UUID
        let vaultID: UUID?
        let selectedAt: UInt64
        let destination: URL
    }

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
            if detail.attachments.isEmpty {
                Label(L10n("attachments.none"), systemImage: "paperclip")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(Array(detail.attachments.enumerated()), id: \.element.id) { index, attachment in
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Label(attachmentLabel(index, attachment), systemImage: "doc")
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .help(attachmentLabel(index, attachment))
                        Spacer()
                        ClavigerIconButton(
                            title: L10n("attachments.download_fmt", attachmentLabel(index, attachment)),
                            systemName: "arrow.down.circle",
                            helpText: L10n("attachments.download_fmt", attachmentLabel(index, attachment))
                        ) {
                            chooseDestination(for: attachment)
                        }
                        .disabled(model.pending)

                        ClavigerIconButton(
                            title: L10n("attachments.remove_fmt", attachmentLabel(index, attachment)),
                            systemName: "trash",
                            helpText: L10n("attachments.remove_fmt", attachmentLabel(index, attachment))
                        ) {
                            verifyChange(.remove(attachment.id), label: L10n("attachments.remove_title"))
                        }
                        .disabled(model.pending)
                    }
                }
            }

            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Button(L10n("attachments.attach_file"), systemImage: "paperclip", action: chooseSource)
                    .disabled(model.pending)
                    .accessibilityIdentifier("item-attachments")

                if writeState == .pending {
                    Button(L10n("attachments.retry_pending")) { verifyChange(.retry, label: L10n("attachments.retry_change")) }
                        .disabled(model.pending)
                    Button(L10n("attachments.discard_recovery_ellipsis"), role: .destructive) { confirmDiscard = true }
                        .disabled(model.pending)
                } else if writeState == .discardOnly {
                    Button(L10n("attachments.discard_recovery_ellipsis"), role: .destructive) { confirmDiscard = true }
                        .disabled(model.pending)
                }
            }

            if let uploading = model.attachmentUploadingName {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    ProgressView().controlSize(.small)
                    Text(L10n("attachments.uploading_fmt", uploading))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if let error = model.attachmentError {
                Label(error, systemImage: "exclamationmark.circle")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
        .task(id: Selection(vaultID: detail.summary.vaultID, item: detail.summary.id, generation: model.vaultGeneration)) {
            writeState = .unavailable
            await updateWriteState()
        }
        #if CLAVIGER_FIXTURE_BUILD
        .onChange(of: model.fixtureAttachmentProofRequest, initial: true) { _, req in
            if req != nil {
                proof = .write(.init(
                    item: detail.summary.id,
                    vaultID: detail.summary.vaultID,
                    selectedAt: model.attachmentSelectionRevision,
                    change: .remove("fixture-attachment"),
                    label: L10n("attachments.save_title")
                ))
            }
        }
        #endif
        .sheet(item: $proof) { request in
            AttachmentProof(label: request.label) { password in
                proof = nil
                switch request {
                case .download(let request): save(request, password: password)
                case .write(let request):
                    Task {
                        let ok = await model.changeAttachment(
                            item: request.item,
                            vaultID: request.vaultID,
                            selectedAt: request.selectedAt,
                            change: request.change,
                            proof: password
                        )
                        await updateWriteState()
                        if ok { await onAttachmentChanged?() }
                    }
                }
            }
        }
        .confirmationDialog(L10n("attachments.discard_dialog_title"), isPresented: $confirmDiscard) {
            Button(L10n("attachments.discard_recovery"), role: .destructive) {
                Task {
                    await model.discardAttachmentRecovery(item: detail.summary.id, vaultID: detail.summary.vaultID)
                    await updateWriteState()
                }
            }
        } message: {
            Text(L10n("attachments.discard_dialog_message"))
        }
    }

    private func updateWriteState() async {
        let state = await model.attachmentWriteState(item: detail.summary.id, vaultID: detail.summary.vaultID)
        if !Task.isCancelled { writeState = state }
    }

    private func attachmentLabel(_ index: Int, _ attachment: VaultAttachment) -> String {
        detail.summary.reprompt && detail.attachments.count > 1 ? "\(attachment.name) \(index + 1)" : attachment.name
    }

    private func chooseSource() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.prompt = L10n("common.choose")
        #if CLAVIGER_FIXTURE_BUILD
        let fixture = FixtureArguments()
        if let state = fixture.stateDirectory,
           let configuration = try? fixture.configuration(),
           configuration.primaryEmail.hasSuffix("@claviger.invalid"),
           (try? VaultEndpoint(configuration.url).canonical.hasPrefix("https://localhost:")) == true {
            let directory = state.appendingPathComponent("picker-input", isDirectory: true)
            if (try? directory.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true {
                panel.directoryURL = directory
            }
        }
        #endif
        let itemRef = detail.summary.workspaceKey
        let selectedAt = model.attachmentSelectionRevision
        panel.begin { result in
            guard result == .OK, let url = panel.url, model.phase == .open, model.workspaceSelection == itemRef,
                  model.attachmentSelectionRevision == selectedAt else { return }
            verifyChange(.upload(url), label: L10n("attachments.upload_title"))
        }
    }

    private func verifyChange(_ change: AttachmentChange, label: String) {
        let item = detail.summary.id
        let vaultID = detail.summary.vaultID
        let selectedAt = model.attachmentSelectionRevision
        if detail.summary.reprompt {
            proof = .write(.init(item: item, vaultID: vaultID, selectedAt: selectedAt, change: change, label: label))
        } else {
            Task {
                let ok = await model.changeAttachment(item: item, vaultID: vaultID, selectedAt: selectedAt, change: change, proof: "")
                await updateWriteState()
                if ok { await onAttachmentChanged?() }
            }
        }
    }

    private func chooseDestination(for attachment: VaultAttachment) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = attachment.name
        panel.canCreateDirectories = true
        let itemRef = detail.summary.workspaceKey
        let needsProof = detail.summary.reprompt
        let selectedAt = model.attachmentSelectionRevision
        panel.begin { result in
            guard result == .OK, let url = panel.url, model.phase == .open, model.workspaceSelection == itemRef,
                  model.attachmentSelectionRevision == selectedAt else { return }
            let request = SaveRequest(
                attachment: attachment,
                item: itemRef.itemID,
                vaultID: itemRef.vaultID,
                selectedAt: selectedAt,
                destination: url
            )
            if needsProof { proof = .download(request) }
            else { save(request, password: nil) }
        }
    }

    private func save(_ request: SaveRequest, password: String?) {
        Task {
            await model.saveAttachment(
                request.attachment,
                item: request.item,
                vaultID: request.vaultID,
                selectedAt: request.selectedAt,
                to: request.destination,
                proof: password
            )
        }
    }
}

private struct AttachmentProof: View {
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @FocusState private var focused: Bool
    let label: String
    let confirm: (String) -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section(L10n("editor.verify_master_password")) {
                    SecureField(L10n("auth.master_password_title"), text: $password)
                        .focused($focused)
                        .onSubmit(submit)
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(label, action: submit)
                        .disabled(password.isEmpty)
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.attachmentProofMinHeight,
            idealHeight: ClavigerMetrics.Sheet.attachmentProofIdealHeight
        )
        .onAppear { focused = true }
    }

    private func submit() {
        guard !password.isEmpty else { return }
        let entered = password
        password = ""
        confirm(entered)
    }
}
