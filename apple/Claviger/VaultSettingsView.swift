import AppKit
import ApplicationServices
import ClavigerCore
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

enum SettingsCategory: String, CaseIterable, Identifiable {
    case general = "General"
    case security = "Security"
    case autofill = "AutoFill & Shortcuts"
    case syncAccount = "Sync & Account"
    case dataFolders = "Data & Folders"
    case about = "About"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .general: "gearshape"
        case .security: "lock.shield"
        case .autofill: "key.horizontal"
        case .syncAccount: "person.crop.circle"
        case .dataFolders: "folder"
        case .about: "info.circle"
        }
    }
}

struct SettingsCategoryList: View {
    @Binding var selection: SettingsCategory

    var body: some View {
        List(selection: $selection) {
            ForEach(SettingsCategory.allCases) { category in
                Label(category.rawValue, systemImage: category.symbol)
                    .padding(.vertical, ClavigerMetrics.Row.settingsCategoryPaddingV)
                    .frame(minHeight: ClavigerMetrics.Row.settingsCategoryMinHeight, alignment: .leading)
                    .tag(category)
                    .listRowSeparator(.hidden)
                    .listRowInsets(ClavigerMetrics.Row.listInsets)
            }
        }
        .listStyle(.inset)
    }
}

struct SettingsDetailView: View {
    let category: SettingsCategory
    @Bindable var model: VaultModel
    @Bindable private var prefs = ClavigerPreferences.shared
    @State private var startAtLogin = SMAppService.mainApp.status == .enabled
    @State private var confirmExport = false
    @State private var exportMessage: String?
    @State private var newFolderName = ""
    @State private var renamingFolder: VaultFolder?
    @State private var renameFolderText = ""
    @State private var deletingFolder: VaultFolder?
    @State private var pinLengthChoice: PINLength = .six
    @State private var newPIN = ""
    @State private var settingPIN = false

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.none) {
            if category != .about {
                Text(category.rawValue)
                    .font(.title2.bold())
                    .padding(.horizontal, ClavigerMetrics.Spacing.xl)
                    .padding(.top, ClavigerMetrics.Spacing.lg)
                    .padding(.bottom, ClavigerMetrics.Spacing.xs)
            } else {
                HStack(spacing: ClavigerMetrics.Spacing.lg) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable()
                        .interpolation(.high)
                        .frame(width: ClavigerMetrics.Icon.appMd, height: ClavigerMetrics.Icon.appMd)
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                        Text("Claviger")
                            .font(.title2.bold())
                        Text(ClavigerBuildInfo.displayString)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.horizontal, ClavigerMetrics.Spacing.xl)
                .padding(.top, ClavigerMetrics.Spacing.lg)
                .padding(.bottom, ClavigerMetrics.Spacing.xs)
            }

            Form {
                switch category {
                case .general:
                    generalPane
                case .security:
                    securityPane
                case .autofill:
                    autofillPane
                case .syncAccount:
                    syncAccountPane
                case .dataFolders:
                    dataFoldersPane
                case .about:
                    aboutPane
                }
            }
            .formStyle(.grouped)
        }
        .onAppear {
            startAtLogin = SMAppService.mainApp.status == .enabled
            if model.pinEnrolled { pinLengthChoice = model.pinLength }
        }
        .confirmationDialog("Export Vault as JSON?", isPresented: $confirmExport) {
            Button("Export JSON…") { exportVault() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The exported file contains vault metadata and item summaries in JSON format. Store it securely.")
        }
        .alert("Rename Folder", isPresented: Binding(
            get: { renamingFolder != nil },
            set: { if !$0 { renamingFolder = nil } }
        )) {
            TextField("Folder name", text: $renameFolderText)
            Button("Rename") {
                if let folder = renamingFolder {
                    model.renameFolder(folder.id, name: renameFolderText)
                }
                renamingFolder = nil
            }
            Button("Cancel", role: .cancel) { renamingFolder = nil }
        }
        .confirmationDialog(
            "Delete Folder \"\(deletingFolder?.name ?? "")\"?",
            isPresented: Binding(
                get: { deletingFolder != nil },
                set: { if !$0 { deletingFolder = nil } }
            )
        ) {
            Button("Delete Folder", role: .destructive) {
                if let folder = deletingFolder {
                    model.deleteFolder(folder.id)
                }
                deletingFolder = nil
            }
            Button("Cancel", role: .cancel) { deletingFolder = nil }
        } message: {
            Text("Items in this folder will remain in your vault without a folder.")
        }
    }

    @ViewBuilder
    private var generalPane: some View {
        Section("Startup & Window") {
            Toggle("Start Claviger at Login", isOn: Binding(
                get: { startAtLogin },
                set: { enabled in
                    do {
                        if enabled { try SMAppService.mainApp.register() }
                        else { try SMAppService.mainApp.unregister() }
                    } catch {}
                    startAtLogin = SMAppService.mainApp.status == .enabled
                }
            ))
            Toggle("Keep running in Menu Bar when closed or on ⌘Q", isOn: $prefs.keepRunningInMenuBar)
        }

        Section("Password Generator Defaults") {
            Stepper("Default length: \(prefs.genLength)", value: $prefs.genLength, in: 8...128)
            Toggle("Uppercase letters (A–Z)", isOn: $prefs.genUppercase)
            Toggle("Lowercase letters (a–z)", isOn: $prefs.genLowercase)
            Toggle("Digits (0–9)", isOn: $prefs.genDigits)
            Toggle("Symbols (!@#$…)", isOn: $prefs.genSymbols)
            Toggle("Avoid ambiguous characters (O, 0, I, l, 1)", isOn: $prefs.genAvoidAmbiguous)
        }

        Section("Passphrase Defaults") {
            Stepper("Words: \(prefs.genPassphraseWords)", value: $prefs.genPassphraseWords, in: PassphraseOptions.wordCounts)
            Picker("Separator", selection: $prefs.genPassphraseSeparator) {
                Text("Hyphen (-)").tag("-")
                Text("Period (.)").tag(".")
                Text("Space ( )").tag(" ")
                Text("Underscore (_)").tag("_")
            }
            Toggle("Capitalize words", isOn: $prefs.genPassphraseCapitalize)
        }
    }

    @ViewBuilder
    private var securityPane: some View {
        Section("Biometrics") {
            if model.touchIDCanEnroll || model.touchIDEnrolled {
                Toggle("Unlock with Touch ID", isOn: Binding(
                    get: { model.touchIDEnrolled },
                    set: { enabled in
                        if enabled {
                            model.touchIDSetupRequested = true
                        } else {
                            model.setTouchID(password: nil)
                        }
                    }
                ))
                .disabled(model.pending)
            } else {
                LabeledContent("Touch ID", value: model.isLocalVault ? "Unavailable on this Mac" : "Unavailable (enable offline unlock first)")
                    .foregroundStyle(.secondary)
            }
        }

        Section("PIN Unlock") {
            Picker("PIN length", selection: $pinLengthChoice) {
                ForEach(PINLength.allCases) { option in
                    Text(option.label).tag(option)
                }
            }
            .disabled(model.pending)
            .onChange(of: pinLengthChoice) {
                if model.pinEnrolled && pinLengthChoice != model.pinLength {
                    settingPIN = true
                    newPIN = ""
                } else if settingPIN {
                    newPIN = String(newPIN.prefix(pinLengthChoice.rawValue))
                }
            }

            Toggle("Unlock with PIN", isOn: Binding(
                get: { model.pinEnrolled || settingPIN },
                set: { enabled in
                    if enabled {
                        newPIN = ""
                        settingPIN = true
                    } else {
                        settingPIN = false
                        newPIN = ""
                        model.disablePIN()
                    }
                }
            ))
            .disabled(model.pending)

            if settingPIN {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    SecureField("Enter \(pinLengthChoice.rawValue)-digit PIN", text: $newPIN)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: newPIN) {
                            let filtered = String(newPIN.filter(\.isNumber).prefix(pinLengthChoice.rawValue))
                            if filtered != newPIN { newPIN = filtered }
                        }
                    Button("Save PIN") {
                        let candidate = newPIN
                        newPIN = ""
                        settingPIN = false
                        model.enrollPIN(candidate, length: pinLengthChoice)
                    }
                    .disabled(!PINUnlockCrypto.isValidPIN(newPIN, length: pinLengthChoice) || model.pending)
                }
            } else if model.pinEnrolled {
                Button("Change PIN") {
                    pinLengthChoice = model.pinLength
                    newPIN = ""
                    settingPIN = true
                }
                .disabled(model.pending)
            }
        }

        if !model.isLocalVault {
            Section("Offline Vault Access") {
                Toggle("Keep an encrypted vault for offline unlock", isOn: $model.rememberOffline)
                if model.rememberOffline {
                    Button("Remove Offline Vault & Sign Out", role: .destructive) {
                        model.signOut()
                    }
                    .disabled(model.pending)
                }
            }
        }

        Section("Auto-Lock") {
            Picker("Lock after inactivity", selection: $prefs.autoLockSeconds) {
                Text("Immediate").tag(0)
                Text("1 minute").tag(60)
                Text("5 minutes").tag(300)
                Text("15 minutes").tag(900)
                Text("30 minutes").tag(1800)
                Text("Never").tag(-1)
            }
            Toggle("Lock when Mac sleeps", isOn: $prefs.lockOnSleep)
            Toggle("Lock when screen locks", isOn: $prefs.lockOnScreenLock)
            Toggle("Lock when folded", isOn: $prefs.lockOnFold)
        }

        Section("Clipboard") {
            Picker("Clear copied secrets after", selection: $prefs.clipboardClearSeconds) {
                Text("10 seconds").tag(10)
                Text("30 seconds").tag(30)
                Text("1 minute").tag(60)
                Text("2 minutes").tag(120)
                Text("Never").tag(0)
            }
        }
    }

    @ViewBuilder
    private var autofillPane: some View {
        Section("Quick Access") {
            Toggle("Enable global Quick Access", isOn: $prefs.quickAccessEnabled)
                .onChange(of: prefs.quickAccessEnabled) {
                    QuickAccessController.shared.syncHotkeyRegistration()
                }
            LabeledContent("Global Shortcut") {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    ShortcutRecorderButton(shortcut: Binding(
                        get: { prefs.quickAccessShortcut },
                        set: { newValue in
                            prefs.quickAccessShortcut = newValue
                            QuickAccessController.shared.syncHotkeyRegistration()
                        }
                    ))
                    .disabled(!prefs.quickAccessEnabled)
                    if prefs.quickAccessShortcut != .defaultShortcut {
                        Button("Reset (\(QuickAccessShortcut.defaultShortcut.displayString))") {
                            prefs.quickAccessShortcut = .defaultShortcut
                            QuickAccessController.shared.syncHotkeyRegistration()
                        }
                        .buttonStyle(.borderless)
                        .foregroundStyle(.secondary)
                    }
                }
            }
            Toggle("Auto-Paste into Active App", isOn: Binding(
                get: { prefs.quickAccessAutoPaste },
                set: { enabled in
                    prefs.quickAccessAutoPaste = enabled
                    if enabled {
                        let promptKey = "AXTrustedCheckOptionPrompt"
                        let trusted = AXIsProcessTrustedWithOptions([promptKey: true] as CFDictionary)
                        if !trusted, let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
                            NSWorkspace.shared.open(url)
                        }
                    }
                }
            ))
            .disabled(!prefs.quickAccessEnabled)
        }

        Section("System AutoFill") {
            LabeledContent("macOS Passwords & AutoFill") {
                Button("Open System Settings…") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension") {
                        NSWorkspace.shared.open(url)
                    }
                }
            }
        }

        Section("URI Matching") {
            Picker("Default URI match detection", selection: $prefs.defaultURIMatch) {
                Text("Base Domain").tag(0)
                Text("Host").tag(1)
                Text("Exact").tag(3)
            }
        }

        Section("Keyboard Shortcuts") {
            VStack(spacing: ClavigerMetrics.Spacing.sm) {
                shortcutRow("Quick Access", prefs.quickAccessShortcut.displayString)
                shortcutRow("New Item", "⌘N")
                shortcutRow("Find in Vault", "⌘F")
                shortcutRow("Sync Vault", "⌘R")
                shortcutRow("Password Generator", "⌘G")
                shortcutRow("Lock Vault", "⌘L")
                shortcutRow("Copy Username", "⌥⌘U")
                shortcutRow("Copy Password", "⇧⌘C")
                shortcutRow("Copy One-Time Code", "⌥⌘C")
                shortcutRow("Edit Item", "⌘E")
                shortcutRow("Settings", "⌘,")
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
        }
    }

    private func shortcutRow(_ title: String, _ keys: String) -> some View {
        LabeledContent(title) {
            Text(keys)
                .font(.body.monospaced())
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var syncAccountPane: some View {
        if model.isLocalVault {
            Section("Local Vault File") {
                let fileName = model.localVaultURL?.lastPathComponent ?? model.email
                LabeledContent("File") {
                    Text(fileName)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(fileName)
                }
                if let url = model.localVaultURL {
                    let dirPath = url.deletingLastPathComponent().path
                    LabeledContent("Location") {
                        Text(dirPath)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .help(dirPath)
                    }
                    Button("Reveal in Finder", systemImage: "folder") {
                        NSWorkspace.shared.activateFileViewerSelecting([url])
                    }
                }
            }
            Section("Sync") {
                Button("Sync Now", systemImage: "arrow.clockwise", action: model.sync)
                    .disabled(model.pending)
            }
            Section {
                Button("Close Vault", role: .destructive, action: model.signOut)
                    .disabled(model.pending)
            }
        } else {
            Section("Account") {
                let emailText = model.email.isEmpty ? "—" : model.email
                LabeledContent("Email") {
                    Text(emailText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(emailText)
                }
                let serverText = model.server.isEmpty ? "—" : model.server
                LabeledContent("Server") {
                    Text(serverText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(serverText)
                }
                if let serverURL = URL(string: model.server), !model.server.isEmpty {
                    Button("Open Web Vault", systemImage: "safari") {
                        NSWorkspace.shared.open(serverURL)
                    }
                }
            }

            Section("Sync") {
                if let vault = model.vault {
                    LabeledContent("Status", value: vault.stale ? "Offline Snapshot" : "Connected & Synced")
                    LabeledContent("Last Sync", value: vault.lastSync.formatted(date: .abbreviated, time: .shortened))
                }
                Toggle("Live Sync (WebSocket)", isOn: Binding(
                    get: { model.liveSync },
                    set: { model.liveSync = $0 }
                ))
                Button("Sync Now", systemImage: "arrow.clockwise", action: model.sync)
                    .disabled(model.pending)
            }

            Section {
                Button("Sign Out", role: .destructive, action: model.signOut)
                    .disabled(model.pending)
            }
        }
    }

    @ViewBuilder
    private var dataFoldersPane: some View {
        Section("Folders") {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                TextField("New folder name", text: $newFolderName)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !name.isEmpty, !model.pending else { return }
                        model.createFolder(name: name)
                        newFolderName = ""
                    }
                Button("Create") {
                    let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !name.isEmpty else { return }
                    model.createFolder(name: name)
                    newFolderName = ""
                }
                .disabled(newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.pending)
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)

            let folders = model.vault?.folders ?? []
            let items = model.vault?.items ?? []
            if folders.isEmpty {
                Text("No folders in vault.")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(folders) { folder in
                    let count = items.filter { $0.folderID == folder.id }.count
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Label(folder.name, systemImage: "folder")
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .help(folder.name)
                        Spacer()
                        Text("\(count)")
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                        Button("Rename", systemImage: "pencil") {
                            renameFolderText = folder.name
                            renamingFolder = folder
                        }
                        .buttonStyle(.borderless)
                        .labelStyle(.iconOnly)
                        .help("Rename Folder")
                        .disabled(model.pending)
                        Button("Delete", systemImage: "trash", role: .destructive) {
                            deletingFolder = folder
                        }
                        .buttonStyle(.borderless)
                        .labelStyle(.iconOnly)
                        .help("Delete Folder")
                        .disabled(model.pending)
                    }
                    .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                }
            }
        }

        Section("Vault Export") {
            Button("Export Vault Summary (JSON)…", systemImage: "square.and.arrow.up") {
                confirmExport = true
            }
            if let exportMessage {
                Text(exportMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var aboutPane: some View {
        Section("Engine & Capabilities") {
            LabeledContent("UI Shell", value: "Native SwiftUI / AppKit")
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            LabeledContent("Crypto Engine", value: "Rust Native SDK (pinned)")
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            LabeledContent("Server Compatibility", value: "Vaultwarden / Bitwarden (standard + cas9/cas10)")
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
        }
    }

    private func exportVault() {
        guard let vault = model.vault else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "claviger-export.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let payload: [String: Any] = [
            "exportedAt": ISO8601DateFormatter().string(from: .now),
            "folders": vault.folders.map { ["id": $0.id.uuidString.lowercased(), "name": $0.name] },
            "items": vault.items.map { item in
                [
                    "id": item.id.uuidString.lowercased(),
                    "name": item.name,
                    "kind": item.kind.rawValue,
                    "favorite": item.favorite,
                    "folderId": item.folderID?.uuidString.lowercased() as Any,
                ]
            },
        ]
        do {
            let data = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: url, options: .atomic)
            exportMessage = "Exported \(vault.items.count) items to \(url.lastPathComponent)."
        } catch {
            exportMessage = "Export failed: \(error.localizedDescription)"
        }
    }
}

private struct ShortcutRecorderButton: View {
    @Binding var shortcut: QuickAccessShortcut
    @State private var recording = false
    @State private var monitor: Any?

    var body: some View {
        Button(recording ? "Press shortcut…" : shortcut.displayString) {
            if recording { stopRecording() } else { startRecording() }
        }
        .font(.body.monospaced())
        .buttonStyle(.bordered)
        .onDisappear { stopRecording() }
    }

    private func startRecording() {
        stopRecording()
        recording = true
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            if event.keyCode == 53 { // Escape cancels
                stopRecording()
                return nil
            }
            if let captured = QuickAccessShortcut.from(event: event) {
                shortcut = captured
                stopRecording()
                return nil
            }
            return nil
        }
    }

    private func stopRecording() {
        if let monitor {
            NSEvent.removeMonitor(monitor)
            self.monitor = nil
        }
        recording = false
    }
}
