import AppKit
#if !CLAVIGER_APP_STORE
import ApplicationServices
#endif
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
    case developer = "Developer"
    case about = "About"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .general: "gearshape"
        case .security: "lock.shield"
        case .autofill: "key.horizontal"
        case .syncAccount: "person.crop.circle"
        case .dataFolders: "folder"
        case .developer: "terminal"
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
        .safeAreaInset(edge: .bottom, spacing: ClavigerMetrics.Spacing.none) {
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.none) {
                Divider()
                Button {
                    selection = .about
                } label: {
                    Text(ClavigerBuildInfo.compactDisplayString)
                        .font(ClavigerMetrics.Typography.captionCompactFont)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, ClavigerMetrics.Spacing.lg)
                        .padding(.vertical, ClavigerMetrics.Spacing.sm)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(ClavigerBuildInfo.displayString)
                .accessibilityIdentifier("SettingsSidebarVersionFooter")
            }
        }
    }
}

struct SettingsDetailView: View {
    let category: SettingsCategory
    @Bindable var model: VaultModel
    @Bindable private var prefs = ClavigerPreferences.shared
    @State private var startAtLogin = SMAppService.mainApp.status == .enabled
    @State private var confirmExport = false
    @State private var confirmDecryptedExport = false
    @State private var exportPasswordProof = ""
    @State private var exportMessage: String?
    @State private var newFolderName = ""
    @State private var renamingFolder: VaultFolder?
    @State private var renameFolderText = ""
    @State private var deletingFolder: VaultFolder?
    @State private var pinLengthChoice: PINLength = .six
    @State private var newPIN = ""
    @State private var confirmPIN = ""
    @State private var settingPIN = false
    @State private var copiedVersion = false
    @State private var sshAgentActive = SSHKeySupport.isAgentSocketActive()
    @State private var copiedSSHSnippet = false
    @State private var copiedCLISnippet = false
    @State private var biometricCLIRunning = BiometricCLIBridge.shared.isRunning
    #if !CLAVIGER_APP_STORE
    @State private var browserExtensionID = UserDefaults.standard.string(forKey: "pref.browserExtensionID") ?? ""
    @State private var browserHostStatus: String?
    #endif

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
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .accessibilityIdentifier("SettingsAboutHeaderVersion")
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
                case .developer:
                    developerPane
                case .about:
                    aboutPane
                }
            }
            .formStyle(.grouped)
        }
        .onAppear {
            startAtLogin = SMAppService.mainApp.status == .enabled
            if model.pinEnrolled { pinLengthChoice = model.pinLength }
            sshAgentActive = SSHKeySupport.isAgentSocketActive()
            biometricCLIRunning = BiometricCLIBridge.shared.isRunning
        }
        .alert("Export Encrypted Vault", isPresented: $confirmExport) {
            SecureField("Master password", text: $exportPasswordProof)
            Button("Export Encrypted (.claviger)…") {
                let proof = exportPasswordProof
                exportPasswordProof = ""
                exportVault(masterPasswordProof: proof)
            }
            Button("Cancel", role: .cancel) {
                exportPasswordProof = ""
            }
        } message: {
            Text("Enter your master password to export a complete AES-256-GCM encrypted .claviger backup (0600 permissions) containing all items, secrets, passkeys, SSH keys, folders, and archived/trashed entries.")
        }
        .alert("Export Decrypted JSON", isPresented: $confirmDecryptedExport) {
            SecureField("Master password", text: $exportPasswordProof)
            Button("Export Unencrypted JSON…", role: .destructive) {
                let proof = exportPasswordProof
                exportPasswordProof = ""
                exportDecryptedJSON(masterPasswordProof: proof)
            }
            Button("Cancel", role: .cancel) {
                exportPasswordProof = ""
            }
        } message: {
            Text("Warning: This creates an unencrypted plaintext JSON file (0600 permissions) containing your passwords and secrets. Enter your master password to confirm.")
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
                    confirmPIN = ""
                } else if settingPIN {
                    newPIN = PINUnlockCrypto.filterDigits(newPIN, length: pinLengthChoice)
                    confirmPIN = PINUnlockCrypto.filterDigits(confirmPIN, length: pinLengthChoice)
                }
            }

            Toggle("Unlock with PIN", isOn: Binding(
                get: { model.pinEnrolled || settingPIN },
                set: { enabled in
                    if enabled {
                        newPIN = ""
                        confirmPIN = ""
                        settingPIN = true
                    } else {
                        settingPIN = false
                        newPIN = ""
                        confirmPIN = ""
                        if model.pinEnrolled {
                            model.disablePIN()
                        }
                    }
                }
            ))
            .disabled(model.pending)

            if settingPIN {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                    SecureField("Enter \(pinLengthChoice.rawValue)-digit PIN", text: $newPIN)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: newPIN) {
                            let filtered = PINUnlockCrypto.filterDigits(newPIN, length: pinLengthChoice)
                            if filtered != newPIN { newPIN = filtered }
                        }
                    SecureField("Confirm \(pinLengthChoice.rawValue)-digit PIN", text: $confirmPIN)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: confirmPIN) {
                            let filtered = PINUnlockCrypto.filterDigits(confirmPIN, length: pinLengthChoice)
                            if filtered != confirmPIN { confirmPIN = filtered }
                        }
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Button("Save PIN") {
                            let candidate = newPIN
                            newPIN = ""
                            confirmPIN = ""
                            settingPIN = false
                            model.enrollPIN(candidate, length: pinLengthChoice)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!PINUnlockCrypto.canSavePIN(pin: newPIN, confirm: confirmPIN, length: pinLengthChoice) || model.pending)
                        Button("Cancel") {
                            newPIN = ""
                            confirmPIN = ""
                            settingPIN = false
                            if model.pinEnrolled { pinLengthChoice = model.pinLength }
                        }
                        .disabled(model.pending)
                    }
                    if PINUnlockCrypto.hasConfirmationMismatch(pin: newPIN, confirm: confirmPIN, length: pinLengthChoice) {
                        Text("PINs do not match.")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            } else if model.pinEnrolled {
                Button("Change PIN") {
                    pinLengthChoice = model.pinLength
                    newPIN = ""
                    confirmPIN = ""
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
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .disabled(!prefs.quickAccessEnabled)
                    if prefs.quickAccessShortcut != .defaultShortcut {
                        Button("Reset (\(QuickAccessShortcut.defaultShortcut.displayString))") {
                            prefs.quickAccessShortcut = .defaultShortcut
                            QuickAccessController.shared.syncHotkeyRegistration()
                        }
                        .buttonStyle(.borderless)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                    }
                }
            }
            #if CLAVIGER_APP_STORE
            Text("Quick Access copies credentials to your auto-clearing clipboard. Enable Claviger in macOS Passwords & AutoFill below to fill passwords and passkeys directly in Safari and apps.")
                .font(.caption)
                .foregroundStyle(.secondary)
            #else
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
            #endif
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

        #if !CLAVIGER_APP_STORE
        Section("Browser Extension (Chrome / Brave / Arc / Edge)") {
            LabeledContent("Extension Bridge") {
                Text(NativeMessagingBridge.shared.isExtensionConnected ? "Connected" : "Waiting for browser extension")
                    .foregroundStyle(NativeMessagingBridge.shared.isExtensionConnected ? .green : .secondary)
            }
            LabeledContent("Extension ID") {
                TextField("32-character Chrome extension ID", text: $browserExtensionID)
                    .textFieldStyle(.roundedBorder)
                    .font(.body.monospaced())
                    .onChange(of: browserExtensionID) {
                        UserDefaults.standard.set(browserExtensionID.trimmingCharacters(in: .whitespacesAndNewlines), forKey: "pref.browserExtensionID")
                    }
            }
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button("Install Native Host…") {
                    installBrowserNativeHostManifests()
                }
                .disabled(!isValidBrowserExtensionID(browserExtensionID))
                if let helperURL = bundledNativeHostHelperURL() {
                    Button("Reveal Native Host…") {
                        NSWorkspace.shared.activateFileViewerSelecting([helperURL])
                    }
                }
            }
            if let browserHostStatus {
                Text(browserHostStatus)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        #endif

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

    #if !CLAVIGER_APP_STORE
    private func isValidBrowserExtensionID(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard trimmed.count == 32 else { return false }
        return trimmed.unicodeScalars.allSatisfy { $0.value >= 97 && $0.value <= 112 }
    }

    private func bundledNativeHostHelperURL() -> URL? {
        let candidate = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/claviger-native-host", isDirectory: false)
        return FileManager.default.isExecutableFile(atPath: candidate.path) ? candidate : nil
    }

    private func installBrowserNativeHostManifests() {
        let extID = browserExtensionID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidBrowserExtensionID(extID) else {
            browserHostStatus = "Enter a valid 32-character Chromium extension ID (a–p)."
            return
        }
        guard let helperURL = bundledNativeHostHelperURL() else {
            browserHostStatus = "Native host helper not found inside Claviger.app/Contents/Helpers."
            return
        }
        let manifest: [String: Any] = [
            "name": "pro.claviger.native_host",
            "description": "Claviger Desktop Native Messaging Host",
            "path": helperURL.path,
            "type": "stdio",
            "allowed_origins": ["chrome-extension://\(extID)/"],
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys]) else {
            browserHostStatus = "Could not serialize native messaging host manifest."
            return
        }
        let support = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support", isDirectory: true)
        let browserSubdirs = [
            "Google/Chrome/NativeMessagingHosts",
            "BraveSoftware/Brave-Browser/NativeMessagingHosts",
            "Arc/User Data/NativeMessagingHosts",
            "Microsoft Edge/NativeMessagingHosts",
        ]
        var installedCount = 0
        for rel in browserSubdirs {
            let dir = support.appendingPathComponent(rel, isDirectory: true)
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let dest = dir.appendingPathComponent("pro.claviger.native_host.json", isDirectory: false)
                try data.write(to: dest, options: .atomic)
                installedCount += 1
            } catch {
                // Skip inaccessible browser profile directories
            }
        }
        browserHostStatus = installedCount > 0
            ? "Installed native host manifest for \(installedCount) browsers. Reload the Claviger extension to connect."
            : "Could not write native host manifests."
    }
    #endif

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
                        ClavigerIconButton(
                            title: "Rename Folder",
                            systemName: "pencil",
                            helpText: "Rename Folder"
                        ) {
                            renameFolderText = folder.name
                            renamingFolder = folder
                        }
                        .disabled(model.pending)
                        ClavigerIconButton(
                            title: "Delete Folder",
                            systemName: "trash",
                            helpText: "Delete Folder"
                        ) {
                            deletingFolder = folder
                        }
                        .disabled(model.pending)
                    }
                    .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                }
            }
        }

        Section("Import & Export") {
            Button("Import from 1Password, Bitwarden, or CSV…", systemImage: "square.and.arrow.down.on.square") {
                model.activity()
                model.importWizardOpen = true
            }
            .disabled(model.pending)
            .accessibilityIdentifier("SettingsImportVaultButton")
            Text("Preview and import 1Password (.1pux), Bitwarden JSON/CSV, Chrome/Edge/Brave CSV, or Apple Passwords CSV with automatic duplicate detection.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            Button("Export Encrypted Vault (.claviger)…", systemImage: "lock.doc") {
                exportPasswordProof = ""
                confirmExport = true
            }
            .disabled(model.pending)
            .accessibilityIdentifier("SettingsExportEncryptedVaultButton")
            Text("Creates an authenticated AES-256-GCM encrypted backup with 0600 permissions preserving all secrets, URIs, TOTP, passkeys, SSH keys, folders, and archived/trashed items.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Button("Export Decrypted JSON…", systemImage: "doc.plaintext") {
                exportPasswordProof = ""
                confirmDecryptedExport = true
            }
            .disabled(model.pending)
            .accessibilityIdentifier("SettingsExportDecryptedJSONButton")
            Text("Requires master password confirmation. Writes a plaintext JSON export (0600 permissions) for migration or archival.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            Button("Export Emergency Kit PDF…", systemImage: "doc.richtext") {
                exportEmergencyKitPDF()
            }
            .disabled(model.pending)
            .accessibilityIdentifier("SettingsExportEmergencyKitButton")
            Text("Generates a printable single-page recovery sheet (0600 permissions) with vault metadata, optional .clavigerkey QR/hex backup, and a handwritten master password box.")
                .font(.caption)
                .foregroundStyle(.secondary)

            if let exportMessage {
                Text(exportMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var developerPane: some View {
        #if CLAVIGER_APP_STORE
        Section("Mac App Store Sandbox") {
            Text("SSH key storage, Ed25519/ECDSA key generation, and OpenSSH key import are fully supported inside your vault.")
                .font(.callout)
            Text("External UNIX socket bridges (SSH_AUTH_SOCK, claviger-cli --biometric, and browser Native Messaging) are unavailable in the sandboxed Mac App Store edition. Use macOS System AutoFill & Passkeys for browser fill, or install the direct Developer ID edition from GitHub Releases for local CLI and SSH agent sockets.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        #else
        Section("SSH Agent (SSH_AUTH_SOCK)") {
            LabeledContent("Socket Path") {
                Text(SSHKeySupport.defaultAgentSocketPath)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
            }
            LabeledContent("Status") {
                HStack(spacing: ClavigerMetrics.Spacing.xs) {
                    Circle()
                        .fill(sshAgentActive ? Color.green : Color.secondary)
                        .frame(width: ClavigerMetrics.Spacing.sm, height: ClavigerMetrics.Spacing.sm)
                    Text(sshAgentActive ? "Active" : "Not Running")
                        .foregroundStyle(sshAgentActive ? .primary : .secondary)
                }
            }
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button(
                    copiedSSHSnippet ? "Copied SSH_AUTH_SOCK" : "Copy Shell Export",
                    systemImage: copiedSSHSnippet ? "checkmark" : "doc.on.doc"
                ) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(SSHKeySupport.shellExportSnippet, forType: .string)
                    copiedSSHSnippet = true
                    Task {
                        try? await Task.sleep(for: .seconds(1.8))
                        copiedSSHSnippet = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("CopySSHAuthSockButton")

                Button("Refresh Status", systemImage: "arrow.clockwise") {
                    sshAgentActive = SSHKeySupport.isAgentSocketActive()
                }
                .buttonStyle(.bordered)
            }
            Text(SSHKeySupport.shellExportSnippet)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }

        Section("Touch ID Biometric CLI Agent") {
            LabeledContent("Socket Path") {
                Text(BiometricCLIBridge.shared.socketPath)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
            }
            Toggle("Enable Biometric CLI Socket (0600, UID-verified)", isOn: Binding(
                get: { biometricCLIRunning },
                set: { enabled in
                    if enabled {
                        BiometricCLIBridge.shared.start(model: model)
                    } else {
                        BiometricCLIBridge.shared.stop()
                    }
                    biometricCLIRunning = BiometricCLIBridge.shared.isRunning
                }
            ))
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button(
                    copiedCLISnippet ? "Copied CLI Command" : "Copy claviger-cli --biometric",
                    systemImage: copiedCLISnippet ? "checkmark" : "terminal"
                ) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString("claviger-cli list --biometric", forType: .string)
                    copiedCLISnippet = true
                    Task {
                        try? await Task.sleep(for: .seconds(1.8))
                        copiedCLISnippet = false
                    }
                }
                .buttonStyle(.bordered)

                Button("Revoke Active Grants", systemImage: "hand.raised") {
                    BiometricCLIBridge.shared.revokeAllGrants()
                    exportMessage = "Revoked all active CLI biometric grants."
                }
                .buttonStyle(.bordered)
                .disabled(!biometricCLIRunning)
            }
            Text("Allows `claviger-cli --biometric` to query this unlocked desktop vault after Touch ID approval with short-lived session grants.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        #endif
    }

    private func exportEmergencyKitPDF() {
        let savePanel = NSSavePanel()
        savePanel.allowedContentTypes = [.pdf]
        savePanel.nameFieldStringValue = "Claviger-Emergency-Kit.pdf"
        savePanel.prompt = "Save Emergency Kit"
        guard savePanel.runModal() == .OK, let destination = savePanel.url else { return }

        var chosenKeyfile: URL?
        if model.isLocalVault {
            let alert = NSAlert()
            alert.messageText = "Include .clavigerkey Keyfile Backup?"
            alert.informativeText = "Optionally embed a .clavigerkey hex backup and QR code in the printed Emergency Kit PDF."
            alert.addButton(withTitle: "Skip Keyfile")
            alert.addButton(withTitle: "Attach .clavigerkey…")
            if alert.runModal() == .alertSecondButtonReturn {
                let openPanel = NSOpenPanel()
                openPanel.canChooseDirectories = false
                openPanel.allowsMultipleSelection = false
                openPanel.prompt = "Attach Keyfile"
                if openPanel.runModal() == .OK {
                    chosenKeyfile = openPanel.url
                }
            }
        }

        do {
            try model.exportEmergencyKitPDF(to: destination, keyfileURL: chosenKeyfile)
            exportMessage = "Saved Emergency Kit PDF (0600) to \(destination.lastPathComponent)."
        } catch {
            exportMessage = error.localizedDescription
        }
    }

    @ViewBuilder
    private var aboutPane: some View {
        Section("Version & Build") {
            LabeledContent("Version") {
                Text(ClavigerBuildInfo.version)
                    .monospacedDigit()
                    .textSelection(.enabled)
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            .accessibilityIdentifier("SettingsAboutVersionRow")

            LabeledContent("Build") {
                Text(ClavigerBuildInfo.buildNumber)
                    .monospacedDigit()
                    .textSelection(.enabled)
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            .accessibilityIdentifier("SettingsAboutBuildRow")

            if !ClavigerBuildInfo.gitSHA.isEmpty {
                LabeledContent("Commit") {
                    Text(ClavigerBuildInfo.gitSHA)
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                }
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                .accessibilityIdentifier("SettingsAboutCommitRow")
            }

            Button(
                copiedVersion ? "Copied Version Info" : "Copy Version Info",
                systemImage: copiedVersion ? "checkmark" : "doc.on.doc"
            ) {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(ClavigerBuildInfo.copyableSummary, forType: .string)
                copiedVersion = true
                Task {
                    try? await Task.sleep(for: .seconds(2))
                    copiedVersion = false
                }
            }
            .accessibilityIdentifier("SettingsCopyVersionButton")
        }

        Section("Author & Source") {
            LabeledContent("Author") {
                Link("\(ClavigerBuildInfo.authorHandle) (\(ClavigerBuildInfo.authorURLString))", destination: ClavigerBuildInfo.authorURL)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(ClavigerBuildInfo.authorURLString)
                    .accessibilityIdentifier("SettingsAboutAuthorLink")
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            .accessibilityIdentifier("SettingsAboutAuthorRow")

            LabeledContent("GitHub") {
                Link(ClavigerBuildInfo.repositoryDisplayName, destination: ClavigerBuildInfo.repositoryURL)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(ClavigerBuildInfo.repositoryURLString)
                    .accessibilityIdentifier("SettingsAboutGitHubLink")
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            .accessibilityIdentifier("SettingsAboutGitHubRow")
        }

        Section("Engine & Capabilities") {
            LabeledContent("UI Shell", value: "Native SwiftUI / AppKit")
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            LabeledContent("Crypto Engine", value: "Rust Native SDK (pinned)")
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            LabeledContent("Server Compatibility", value: "Vaultwarden / Bitwarden (standard + cas9/cas10)")
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
        }
    }

    private func exportVault(masterPasswordProof: String) {
        guard model.vault != nil, !masterPasswordProof.isEmpty else {
            exportMessage = "Master password is required to export your vault."
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.data]
        panel.allowsOtherFileTypes = true
        panel.nameFieldStringValue = "claviger-vault-backup.claviger"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        exportMessage = "Encrypting vault backup…"
        Task {
            do {
                let report = try await model.exportEncryptedVault(to: url, masterPasswordProof: masterPasswordProof)
                exportMessage = "Exported \(report.activeCount) active, \(report.inactiveCount) archived/trashed items, and \(report.folderCount) folders to \(url.lastPathComponent) (encrypted, 0600)."
            } catch {
                exportMessage = "Export failed: \(error.localizedDescription)"
            }
        }
    }

    private func exportDecryptedJSON(masterPasswordProof: String) {
        guard model.vault != nil, !masterPasswordProof.isEmpty else {
            exportMessage = "Master password is required to export your vault."
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.allowsOtherFileTypes = true
        panel.nameFieldStringValue = "claviger-vault-export.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        exportMessage = "Exporting decrypted vault JSON…"
        Task {
            do {
                let report = try await model.exportDecryptedVaultJSON(to: url, masterPasswordProof: masterPasswordProof)
                exportMessage = "Exported \(report.activeCount) active, \(report.inactiveCount) archived/trashed items, and \(report.folderCount) folders to \(url.lastPathComponent) (unencrypted JSON, 0600)."
            } catch {
                exportMessage = "Export failed: \(error.localizedDescription)"
            }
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
        .lineLimit(1)
        .fixedSize(horizontal: true, vertical: false)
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
