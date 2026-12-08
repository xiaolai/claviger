import AppKit
import CClavigerNSH
import ClavigerCore
import SwiftUI

struct NSHShellWindow: View {
    @Bindable var model: VaultModel
    @State private var credentials = false
    @State private var generator = false
    @State private var newItem = false
    @State private var editing: EditSelection?
    @State private var lifecycle = false
    @State private var confirmCloseCheck = false
    @State private var confirmResetHistory = false
    @State private var viewedField: String?
    @State private var collection: UUID?

    var body: some View {
        VStack(spacing: ClavigerMetrics.Spacing.none) {
            if model.phase == .open {
                createStatus
                #if CLAVIGER_WRITE_BUILD
                HStack {
                    Spacer()
                    Button("Archive & Trash") { lifecycle = true }
                        .accessibilityIdentifier("vault-lifecycle")
                        .disabled(model.pending)
                }
                .padding(.horizontal, ClavigerMetrics.NSH.barPaddingH)
                .padding(.vertical, ClavigerMetrics.NSH.barPaddingV)
                #endif
                if let collections = model.vault?.collections, !collections.isEmpty {
                    Picker("Collection", selection: $collection) {
                        Text("All Collections").tag(nil as UUID?)
                        ForEach(collections) { Text($0.name).tag(Optional($0.id)) }
                    }
                    .accessibilityIdentifier("vault-collections")
                    .padding(.horizontal, ClavigerMetrics.NSH.barPaddingH)
                    .padding(.vertical, ClavigerMetrics.NSH.barPaddingV)
                }
            }
            NSHSurface(snapshot: snapshot, focusRequest: model.searchFocusRequest, handle: handle)
                .id(model.phase == .open)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            if model.phase == .open, let detail = model.detail {
                AttachmentDownloads(detail: detail, model: model)
                    .padding(.horizontal, ClavigerMetrics.NSH.sectionPaddingH)
                disclosure(for: detail)
            }
        }
        .sheet(isPresented: $credentials) {
            NSHCredentials(model: model)
        }
        .sheet(item: $model.verification, onDismiss: model.cancelPrompt) { verification in
            VerificationView { password in model.authorize(password, verification: verification) }
                .interactiveDismissDisabled()
                .environment(model)
        }
        .sheet(isPresented: $generator, onDismiss: { model.generatedPassword = "" }) {
            GeneratorView(model: model)
        }
        .sheet(isPresented: $newItem) {
            NewItemSheet(model: model)
        }
        .sheet(item: $editing) { selection in
            ItemEditSheet(model: model, selection: selection)
                .interactiveDismissDisabled(model.pending)
        }
        .sheet(isPresented: $lifecycle) {
            LifecycleManagementSheet(model: model)
                .interactiveDismissDisabled(model.pending)
        }
        .alert("Close this save check?", isPresented: $confirmCloseCheck) {
            Button("Keep Checking", role: .cancel) {}
            Button("Close Check") { Task { await model.acknowledgeCreate(closeUnconfirmed: true) } }
        } message: {
            Text("The item may still appear after a sync. You can start a different draft.")
        }
        .alert("Start new save history?", isPresented: $confirmResetHistory) {
            Button("Cancel", role: .cancel) {}
            Button("Start New History") { Task { await model.acknowledgeCreate(resetHistory: true) } }
        } message: {
            Text("Check your vault for items you tried to save before the history became unavailable. Starting over removes duplicate protection for those drafts.")
        }
        .onChange(of: model.selection) {
            viewedField = nil
            if editing?.id != model.selection { editing = nil }
        }
        .onChange(of: collection) { model.select(nil) }
        .onChange(of: model.vault?.collections.map(\.id)) {
            if let collection, model.vault?.collections.contains(where: { $0.id == collection }) != true {
                self.collection = nil
            }
        }
        .onChange(of: model.phase) {
            credentials = false
            viewedField = nil
            if model.phase != .open {
                collection = nil
                generator = false
                newItem = false
                editing = nil
                lifecycle = false
                confirmCloseCheck = false
                confirmResetHistory = false
            }
        }
    }

    @ViewBuilder
    private var createStatus: some View {
        switch model.vault?.itemCreation {
        case .historyUnavailable:
            HStack {
                Text("Save history is unavailable.")
                Spacer()
                Button("Start New History") { confirmResetHistory = true }.disabled(model.pending)
            }
            .padding(ClavigerMetrics.NSH.statusPadding)
        case .uncertain:
            HStack {
                Text("Save unconfirmed. Sync to check for the item.")
                Spacer()
                Button("Check Now", action: model.sync).disabled(model.pending)
                Button("Close Check") { confirmCloseCheck = true }.disabled(model.pending)
            }
            .padding(ClavigerMetrics.NSH.statusPadding)
        case .saved:
            HStack {
                Text("Item saved")
                Spacer()
                Button("Done") { Task { await model.acknowledgeCreate() } }.disabled(model.pending)
            }
            .padding(ClavigerMetrics.NSH.statusPadding)
        default: EmptyView()
        }
    }

    @ViewBuilder
    private func disclosure(for detail: ItemDetail) -> some View {
        let fields = detail.fields.compactMap { field in
            let value = model.revealed[field.id] ?? (viewedField == field.id ? field.value : nil)
            return value.map { (field, $0) }
        }
        if !fields.isEmpty || model.code != nil {
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: ClavigerMetrics.NSH.disclosureStackSpacing) {
                    ForEach(fields, id: \.0.id) { field, value in
                        HStack(alignment: .firstTextBaseline, spacing: ClavigerMetrics.NSH.disclosureSpacing) {
                            Text(field.label).font(.caption).foregroundStyle(.secondary)
                            Text(value).monospaced().textSelection(.disabled)
                                .accessibilityIdentifier("field-\(field.id)")
                            Spacer()
                            Button("Hide") {
                                if field.secret { model.hide(field.id) }
                                else { viewedField = nil }
                            }
                        }
                    }
                    if let code = model.code {
                        HStack(alignment: .firstTextBaseline, spacing: ClavigerMetrics.NSH.disclosureSpacing) {
                            Text("One-time code").font(.caption).foregroundStyle(.secondary)
                            Text(code.code).monospacedDigit().textSelection(.disabled)
                                .accessibilityIdentifier("item-totp")
                            Spacer()
                            Button("Hide Code", action: model.hideCode)
                        }
                    }
                }
                .padding(.horizontal, ClavigerMetrics.NSH.sectionPaddingH)
                .padding(.vertical, ClavigerMetrics.NSH.statusPadding)
            }
            .scrollBounceBehavior(.basedOnSize)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxHeight: ClavigerMetrics.NSH.disclosureMaxHeight)
        }
    }

    private var snapshot: NSHSnapshot {
        let phase: String
        switch model.phase {
        case .starting: phase = "starting"
        case .signedOut: phase = "signedOut"
        case .locked: phase = "locked"
        case .open: phase = "open"
        }
        let vault = model.phase == .open ? model.vault : nil
        #if CLAVIGER_WRITE_BUILD
        let canEdit = vault?.stale == false && model.detail?.summary.collectionIDs.isEmpty == true
        #else
        let canEdit = false
        #endif
        let detail = (vault != nil ? model.detail : nil).map { detail in
            NSHSnapshot.Detail(
                id: detail.summary.id.uuidString,
                name: detail.summary.name,
                kind: detail.summary.kind.label,
                reprompt: detail.summary.reprompt,
                fields: detail.fields.map { field in
                    .init(id: field.id, label: field.label, secret: field.secret, revealed: model.revealed[field.id] != nil)
                },
                hasTotp: detail.hasTOTP,
                showingTotp: model.code != nil,
                canEdit: canEdit
            )
        }
        let freshness = vault.map { vault in
            let date = vault.lastSync.formatted(.dateTime.month().day().hour().minute())
            let title = vault.stale ? "Offline snapshot" : "Last synced"
            let count = vault.unavailable > 0 ? " · \(vault.unavailable) unavailable" : ""
            #if CLAVIGER_WRITE_BUILD
            return "\(title) \(date)\(count)"
            #else
            return "\(title) \(date) · Read only\(count)"
            #endif
        } ?? ""
        return NSHSnapshot(phase: phase, account: model.phase == .locked ? model.email : "",
                           pending: model.pending, banner: model.alert ?? model.status ?? "",
                           freshness: freshness, items: vault?.items.filter { item in
                               collection.map(item.collectionIDs.contains) ?? true
                           }.map { item in
                               .init(id: item.id.uuidString, name: item.name, kind: item.kind.label, favorite: item.favorite,
                                     folderID: item.folderID?.uuidString)
                           } ?? [], folders: vault?.folders.map { .init(id: $0.id.uuidString, name: $0.name) } ?? [],
                           selected: vault != nil ? model.selection?.uuidString : nil, detail: detail,
                           canCreateItem: vault?.itemCreation == .available)
    }

    private func handle(_ action: NSHAction) {
        if action.kind == "authenticate" {
            guard [.signedOut, .locked].contains(model.phase), !model.pending else { return }
            credentials = true
            return
        }
        guard model.phase == .open else { return }
        if action.kind == "lock" {
            model.lock()
            return
        }
        guard !credentials, !generator, !newItem, editing == nil, model.verification == nil else { return }
        switch action.kind {
        case "activity": model.activity()
        case "createItem":
            guard model.vault?.itemCreation == .available, !model.pending else { return }
            model.activity()
            newItem = true
        case "sync":
            viewedField = nil
            model.sync()
        case "generator":
            viewedField = nil
            model.activity()
            generator = true
        default: handleItem(action)
        }
    }

    private func handleItem(_ action: NSHAction) {
        guard let uuid = action.item.flatMap(UUID.init(uuidString:)), !model.pending else { return }
        if action.kind == "select" {
            guard model.vault?.items.contains(where: { $0.id == uuid }) == true else { return }
            viewedField = nil
            model.select(uuid)
            return
        }
        guard model.selection == uuid else { return }
        if action.kind == "clearSelection" {
            model.select(nil)
            return
        }
        guard let detail = model.detail, detail.summary.id == uuid else { return }
        #if CLAVIGER_WRITE_BUILD
        if action.kind == "editItem", model.vault?.stale == false, detail.summary.collectionIDs.isEmpty {
            model.activity()
            editing = .init(id: uuid, protected: detail.summary.reprompt)
            return
        }
        #endif
        if detail.hasTOTP {
            switch action.kind {
            case "showTOTP": model.request(.showTOTP, item: uuid); return
            case "copyTOTP": model.request(.copyTOTP, item: uuid); return
            case "hideTOTP": model.hideCode(); return
            default: break
            }
        }
        guard let field = detail.fields.first(where: { $0.id == action.field }) else { return }
        switch action.kind {
        case "view" where !field.secret:
            viewedField = field.id
            model.activity()
        case "hide" where field.secret:
            model.hide(field.id)
        case "reveal" where field.secret:
            model.request(.reveal(field: field.id), item: uuid)
        case "copy":
            model.request(.copy(field: field.id), item: uuid)
        default: break
        }
    }
}

private struct LifecycleManagementSheet: View {
    private struct Selection {
        let item: UUID
        let name: String
        let action: ItemLifecycleAction
        let title: String
    }

    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    @State private var selection: Selection?
    @State private var password = ""
    @State private var message: String?

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.NSH.sheetSpacing) {
            Text("Archive & Trash").font(.headline)
            if let selection {
                Text(selection.name)
                SecureField("Master password", text: $password)
                    .accessibilityIdentifier("lifecycle-password")
                HStack {
                    Button("Cancel") { self.selection = nil; password = "" }
                        .disabled(model.pending)
                    Spacer()
                    Button(selection.title) { Task { await submit(selection) } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.pending || password.isEmpty)
                }
            } else {
                if let item = model.detail?.summary, item.collectionIDs.isEmpty {
                    HStack {
                        Text(item.name)
                        Spacer()
                        action(item.id, name: item.name, .archive, title: "Archive")
                        action(item.id, name: item.name, .trash, title: "Move to Trash")
                    }
                }
                List {
                    group("Archive", state: .archived)
                    group("Trash", state: .trash)
                }
                .frame(minHeight: ClavigerMetrics.NSH.lifecycleMinHeight, maxHeight: ClavigerMetrics.NSH.lifecycleMaxHeight)
                HStack {
                    Spacer()
                    Button("Done") { dismiss() }
                }
            }
            if let message { Text(message).foregroundStyle(.secondary) }
        }
        .padding(ClavigerMetrics.NSH.sheetPadding)
        .frame(width: ClavigerMetrics.NSH.lifecycleWidth)
    }

    private func group(_ title: String, state: ItemLifecycleState) -> some View {
        Section(title) {
            let items = model.vault?.inactive.filter { $0.state == state } ?? []
            if items.isEmpty { Text("Empty").foregroundStyle(.secondary) }
            ForEach(items) { item in
                HStack {
                    Text(item.name)
                    Spacer()
                    if state == .trash {
                        action(item.id, name: item.name, .restore, title: "Restore")
                    } else {
                        action(item.id, name: item.name, .unarchive, title: "Unarchive")
                        action(item.id, name: item.name, .trash, title: "Move to Trash")
                    }
                }
            }
        }
    }

    private func action(_ id: UUID, name: String, _ action: ItemLifecycleAction, title: String) -> some View {
        Button(title) {
            selection = .init(item: id, name: name, action: action, title: title)
            message = nil
        }
        .buttonStyle(.borderless)
        .disabled(model.pending || model.vault?.stale != false)
    }

    private func submit(_ selection: Selection) async {
        let proof = password
        password = ""
        do {
            try await model.changeItemLifecycle(selection.item, action: selection.action, password: proof)
            self.selection = nil
            message = "Item updated."
        } catch {
            self.selection = nil
            message = error.localizedDescription
        }
    }
}

private struct NSHSnapshot: Encodable, Equatable {
    struct Item: Encodable, Equatable {
        let id: String
        let name: String
        let kind: String
        let favorite: Bool
        let folderID: String?
    }

    struct Folder: Encodable, Equatable {
        let id: String
        let name: String
    }

    struct Detail: Encodable, Equatable {
        struct Field: Encodable, Equatable {
            let id: String
            let label: String
            let secret: Bool
            let revealed: Bool
        }

        let id: String
        let name: String
        let kind: String
        let reprompt: Bool
        let fields: [Field]
        let hasTotp: Bool
        let showingTotp: Bool
        let canEdit: Bool
    }

    let phase: String
    let account: String
    let pending: Bool
    let banner: String
    let freshness: String
    let items: [Item]
    let folders: [Folder]
    let selected: String?
    let detail: Detail?
    let canCreateItem: Bool
}

private struct EditSelection: Identifiable {
    let id: UUID
    let protected: Bool
}

private struct ItemEditSheet: View {
    enum Field: String, CaseIterable, Identifiable {
        case name = "Name", notes = "Notes", password = "Password", folder = "Folder", favorite = "Favorite"
        var id: Self { self }
    }

    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    let selection: EditSelection
    @State private var draft: ItemEditDraft?
    @State private var field = Field.name
    @State private var name = ""
    @State private var notes = ""
    @State private var folderID: UUID?
    @State private var favorite = false
    @State private var password = ""
    @State private var replacement = ""
    @State private var needsReplacementProof = false
    @State private var needsProof = false
    @State private var error: String?
    @State private var saveConsumed = false

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
            Text("Edit Item").font(.headline)
            if let draft {
                Picker("Field", selection: $field) {
                    ForEach(Field.allCases.filter { field in
                        switch field {
                        case .password: draft.passwordChangeNeedsProof != nil
                        case .folder, .favorite: draft.metadata != nil
                        default: true
                        }
                    }) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .onChange(of: field) {
                    replacement = ""
                    password = ""
                }
                switch field {
                case .name:
                    TextField("Name", text: $name).accessibilityIdentifier("item-edit-name")
                case .notes:
                    TextEditor(text: $notes)
                        .frame(minHeight: ClavigerMetrics.NSH.editNotesMinHeight)
                        .accessibilityLabel("Notes")
                        .accessibilityIdentifier("item-edit-notes")
                case .password:
                    SecureField("New password", text: $replacement)
                        .accessibilityIdentifier("item-edit-new-password")
                    if needsReplacementProof {
                        SecureField("Master password", text: $password)
                            .accessibilityIdentifier("item-edit-password")
                    }
                case .folder:
                    Picker("Folder", selection: $folderID) {
                        Text("No folder").tag(nil as UUID?)
                        ForEach(draft.metadata?.folders ?? []) { folder in
                            Text(folder.name).tag(Optional(folder.id))
                        }
                    }
                    .accessibilityIdentifier("item-edit-folder")
                case .favorite:
                    Toggle("Favorite", isOn: $favorite).accessibilityIdentifier("item-edit-favorite")
                }
            } else if needsProof {
                SecureField("Master password", text: $password)
                    .accessibilityIdentifier("item-edit-password")
                    .onSubmit { if !password.isEmpty, !model.pending { loadWithProof() } }
            } else if model.pending || error == nil {
                ProgressView()
            }
            if let error { Text(error).foregroundStyle(.red).accessibilityIdentifier("item-edit-error") }
            HStack {
                Spacer()
                Button(saveConsumed ? "Close" : "Cancel") { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.pending)
                if let draft {
                    Button("Save") { Task { await save(draft) } }
                        .keyboardShortcut(.defaultAction)
                        .accessibilityIdentifier("item-edit-save")
                        .disabled(model.pending || saveConsumed || change(for: draft) == nil)
                } else if needsProof {
                    Button("Continue", action: loadWithProof)
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.pending || password.isEmpty)
                }
            }
        }
        .padding(ClavigerMetrics.NSH.sheetPadding)
        .frame(width: ClavigerMetrics.NSH.editWidth)
        .task {
            needsProof = selection.protected
            if !needsProof { await load(proof: nil) }
        }
        .onDisappear {
            password = ""
            replacement = ""
            name = ""
            notes = ""
            if let draft { model.cancelItemEdit(draft.id) }
        }
    }

    private func loadWithProof() {
        let proof = password
        password = ""
        Task { await load(proof: proof) }
    }

    private func load(proof: String?) async {
        error = nil
        do {
            let prepared = try await model.prepareItemEdit(selection.id, password: proof)
            guard !Task.isCancelled else {
                model.cancelItemEdit(prepared.id)
                return
            }
            name = prepared.name
            notes = prepared.notes ?? ""
            folderID = prepared.metadata?.folderID
            favorite = prepared.metadata?.favorite ?? false
            needsReplacementProof = prepared.passwordChangeNeedsProof == true
            draft = prepared
        } catch {
            if error as? PilotError == .wrongPassword {
                needsProof = true
                if proof == nil { return }
            }
            self.error = error.localizedDescription
        }
    }

    private func change(for draft: ItemEditDraft) -> ItemEdit? {
        switch field {
        case .name:
            let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
            return !title.isEmpty && title.utf8.count <= 256 && title != draft.name ? .name(title) : nil
        case .notes:
            guard notes.utf8.count <= 8192, notes != (draft.notes ?? "") else { return nil }
            return notes.isEmpty ? .clearNotes : .notes(notes)
        case .password:
            guard draft.passwordChangeNeedsProof != nil, !replacement.isEmpty, replacement.utf8.count <= 4096,
                  !needsReplacementProof || !password.isEmpty else { return nil }
            return .password(replacement)
        case .folder:
            guard let metadata = draft.metadata, metadata.folderID != folderID else { return nil }
            return .folder(folderID)
        case .favorite:
            guard let metadata = draft.metadata, metadata.favorite != favorite else { return nil }
            return .favorite(favorite)
        }
    }

    private func save(_ draft: ItemEditDraft) async {
        guard let change = change(for: draft) else { return }
        let proof = password.isEmpty ? nil : password
        password = ""
        replacement = ""
        do {
            try await model.saveItemEdit(draft, change: change, passwordProof: proof)
            dismiss()
        } catch {
            if case .password = change, error as? PilotError == .wrongPassword {
                needsReplacementProof = true
            } else {
                saveConsumed = true
            }
            self.error = error.localizedDescription
        }
    }
}

private struct NewItemSheet: View {
    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    @State private var name = ""
    @State private var notes = ""
    @State private var kind = ItemKind.note
    @State private var username = ""
    @State private var password = ""
    @State private var website = ""
    @State private var personal: [String: String] = [:]
    @FocusState private var titleFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.md) {
            Text("New Item").font(.headline)
            HStack {
                typeButton("Secure Note", .note)
                typeButton("Login", .login)
                typeButton("Card", .card)
                typeButton("Identity", .identity)
            }
            .buttonStyle(.bordered)
            ScrollView {
                VStack(alignment: .leading, spacing: ClavigerMetrics.NSH.formStackSpacing) {
                    TextField("Title", text: $name)
                        .focused($titleFocused)
                        .accessibilityIdentifier("new-note-title")
                    if kind == .login {
                        TextField("Username", text: $username).accessibilityIdentifier("new-item-username")
                        SecureField("Password", text: $password).accessibilityIdentifier("new-item-password")
                        TextField("Exact HTTPS address (optional)", text: $website).accessibilityIdentifier("new-item-website")
                    }
                    ForEach(personalKind?.inputs ?? []) { field in
                        let input = Binding(get: { personal[field.id] ?? "" }, set: { personal[field.id] = $0 })
                        Group {
                            if field.secret { SecureField(field.label, text: input) }
                            else { TextField(field.label, text: input) }
                        }
                        .accessibilityIdentifier("new-item-personal-\(field.id)")
                    }
                    Text("Note")
                    TextEditor(text: $notes)
                        .frame(minHeight: ClavigerMetrics.NSH.newNoteMinHeight)
                        .accessibilityLabel("Note")
                        .accessibilityIdentifier("new-note-body")
                }
            }
            .frame(
                minHeight: ClavigerMetrics.NSH.newScrollMinHeight,
                idealHeight: kind == .identity ? ClavigerMetrics.NSH.newScrollIdentityHeight : ClavigerMetrics.NSH.newScrollIdealHeight,
                maxHeight: ClavigerMetrics.NSH.newScrollMaxHeight
            )
            if let alert = model.alert {
                Text(alert).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.pending)
                Button("Save") {
                    let draft = (name, notes, details)
                    Task {
                        if await model.createItem(name: draft.0, notes: draft.1, details: draft.2) { dismiss() }
                    }
                }
                .disabled(model.pending || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                          || name.utf8.count > 256 || notes.utf8.count > 8192 || details?.isValid == false)
                .accessibilityIdentifier("new-note-save")
            }
        }
        .padding(ClavigerMetrics.NSH.sheetPaddingCompact)
        .frame(minWidth: ClavigerMetrics.NSH.newMinWidth)
        .disabled(model.pending)
        .interactiveDismissDisabled(model.pending)
        .onAppear { titleFocused = true }
    }

    private func typeButton(_ label: String, _ value: ItemKind) -> some View {
        Button(label) {
            if kind != value {
                personal.removeAll()
                password = ""
            }
            kind = value
        }
        .tint(kind == value ? .accentColor : .secondary)
        .accessibilityAddTraits(kind == value ? .isSelected : [])
        .accessibilityIdentifier("new-item-type-\(value.rawValue)")
    }

    private var personalKind: NewPersonalDetails.Kind? {
        switch kind {
        case .card: .card
        case .identity: .identity
        case .login, .note, .sshKey: nil
        }
    }

    private var details: NewItemDetails? {
        switch kind {
        case .login: .login(NewLogin(username: username, password: password, website: website))
        case .card: .personal(NewPersonalDetails(kind: .card, fields: personal))
        case .identity: .personal(NewPersonalDetails(kind: .identity, fields: personal))
        case .note, .sshKey: nil
        }
    }
}

private struct NSHAction: Decodable {
    let kind: String
    let item: String?
    let field: String?
}

private struct NSHSurface: NSViewRepresentable {
    let snapshot: NSHSnapshot
    let focusRequest: UUID
    let handle: @MainActor (NSHAction) -> Void

    @MainActor
    final class Coordinator {
        var shell: UnsafeMutableRawPointer?
        var snapshot: NSHSnapshot?
        var focusRequest: UUID?
        var handle: @MainActor (NSHAction) -> Void

        init(handle: @escaping @MainActor (NSHAction) -> Void) { self.handle = handle }
    }

    func makeCoordinator() -> Coordinator { Coordinator(handle: handle) }

    func makeNSView(context: Context) -> NSView {
        let coordinator = context.coordinator
        let opaque = Unmanaged.passUnretained(coordinator).toOpaque()
        let shell = claviger_nsh_create({ context, bytes, count in
            guard let context, let bytes else { return }
            let message = Data(bytes: bytes, count: count)
            guard let action = try? JSONDecoder().decode(NSHAction.self, from: message) else { return }
            MainActor.assumeIsolated {
                Unmanaged<Coordinator>.fromOpaque(context).takeUnretainedValue().handle(action)
            }
        }, opaque)
        coordinator.shell = shell
        coordinator.focusRequest = focusRequest
        guard let shell, let view = claviger_nsh_view(shell) else {
            let fallback = NSTextField(labelWithString: "Claviger could not initialize the vault interface.")
            fallback.alignment = .center
            return fallback
        }
        return Unmanaged<NSView>.fromOpaque(view).takeUnretainedValue()
    }

    func updateNSView(_ view: NSView, context: Context) {
        let coordinator = context.coordinator
        coordinator.handle = handle
        guard let shell = coordinator.shell else { return }
        if coordinator.snapshot != snapshot, let bytes = try? JSONEncoder().encode(snapshot) {
            let accepted = bytes.withUnsafeBytes { buffer in
                claviger_nsh_update(shell, buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
            }
            if accepted { coordinator.snapshot = snapshot }
        }
        if coordinator.focusRequest != focusRequest {
            coordinator.focusRequest = focusRequest
            claviger_nsh_focus_search(shell)
        }
    }

    static func dismantleNSView(_ view: NSView, coordinator: Coordinator) {
        view.isHidden = true
        if let shell = coordinator.shell {
            claviger_nsh_destroy(shell)
            coordinator.shell = nil
        }
    }
}

private struct NSHCredentials: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var model: VaultModel
    @State private var password = ""
    @State private var code = ""
    @FocusState private var passwordFocused: Bool

    var body: some View {
        let online = model.phase == .signedOut || model.showOnlineSignIn
        VStack(alignment: .leading, spacing: ClavigerMetrics.NSH.sheetSpacing) {
            Text(online ? "Sign in to your vault" : "Unlock your vault").font(.title2.bold())
            if online && model.phase == .signedOut {
                TextField("Server address", text: $model.server, prompt: Text(verbatim: "https://claviger.pro"))
                    .accessibilityIdentifier("server-address")
                TextField("Email address", text: $model.email).accessibilityIdentifier("email-address")
            }
            SecureField("Master password", text: $password)
                .accessibilityIdentifier("master-password")
                .focused($passwordFocused)
                .onSubmit { submit(online: online) }
            if online {
                if model.showAuthenticator {
                    SecureField("Authenticator code", text: $code)
                        .accessibilityIdentifier("authenticator-code")
                        .onSubmit { submit(online: online) }
                } else {
                    Button("Use an authenticator code") { model.showAuthenticator = true }.buttonStyle(.link)
                }
                Toggle("Keep an encrypted vault for offline unlock", isOn: $model.rememberOffline)
            }
            if !online && model.touchIDEnrolled {
                Button("Unlock with Touch ID", systemImage: "touchid", action: model.unlockWithTouchID)
                    .accessibilityIdentifier("unlock-touch-id")
                    .disabled(model.pending)
            }
            if let alert = model.alert {
                Text(alert).foregroundStyle(.orange).accessibilityIdentifier("vault-error")
            }
            HStack {
                if model.phase == .locked {
                    Button(online ? "Unlock offline" : "Sign in online") {
                        model.showOnlineSignIn.toggle()
                        model.alert = nil
                        password = ""
                        code = ""
                    }
                    .disabled(model.pending || model.server.isEmpty)
                    Button("Sign Out", action: model.signOut).disabled(model.pending)
                }
                Spacer()
                if model.pending { ProgressView().controlSize(.small) }
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.pending)
                Button(online ? "Sign In" : "Unlock") { submit(online: online) }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(model.pending || password.isEmpty)
            }
        }
        .padding(ClavigerMetrics.NSH.sheetPadding)
        .frame(width: ClavigerMetrics.NSH.credentialsWidth)
        .onAppear { passwordFocused = model.phase == .locked }
    }

    private func submit(online: Bool) {
        guard !model.pending, !password.isEmpty else { return }
        if online { model.signIn(password, code: code) }
        else { model.unlock(password) }
        password = ""
        code = ""
    }
}
