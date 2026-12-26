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

    var localizedTitle: String {
        switch self {
        case .general: L10n("settings.category.general")
        case .security: L10n("settings.category.security")
        case .autofill: L10n("settings.category.autofill")
        case .syncAccount: L10n("settings.category.sync_account")
        case .dataFolders: L10n("settings.category.data_folders")
        case .developer: L10n("settings.category.developer")
        case .about: L10n("settings.category.about")
        }
    }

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
    @Bindable private var l10n = ClavigerLocalizationStore.shared

    var body: some View {
        let _ = l10n.revision
        List(selection: $selection) {
            ForEach(SettingsCategory.allCases) { category in
                Label(category.localizedTitle, systemImage: category.symbol)
                    .padding(.vertical, ClavigerMetrics.Row.settingsCategoryPaddingV)
                    .frame(minHeight: ClavigerMetrics.Row.settingsCategoryMinHeight, alignment: .leading)
                    .tag(category)
                    .listRowSeparator(.hidden)
                    .listRowInsets(ClavigerMetrics.Row.listInsets)
            }
        }
        .listStyle(.inset)
        .id(l10n.revision)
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
    @Bindable private var l10n = ClavigerLocalizationStore.shared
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
    @State private var copyFeedbackTasks: [String: Task<Void, Never>] = [:]
    @State private var biometricCLIRunning = BiometricCLIBridge.shared.isRunning
    #if !CLAVIGER_APP_STORE
    @State private var browserExtensionID = UserDefaults.standard.string(forKey: "pref.browserExtensionID") ?? ""
    @State private var browserHostStatus: String?
    #endif

    var body: some View {
        let _ = l10n.revision
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.none) {
            if category != .about {
                Text(category.localizedTitle)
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
        .onDisappear {
            for task in copyFeedbackTasks.values { task.cancel() }
            copyFeedbackTasks.removeAll()
            copiedVersion = false
            copiedSSHSnippet = false
            copiedCLISnippet = false
        }
        .alert(L10n("settings.export.encrypted_title"), isPresented: $confirmExport) {
            SecureField(L10n("auth.master_password"), text: $exportPasswordProof)
            Button(L10n("settings.export.encrypted_confirm")) {
                let proof = exportPasswordProof
                exportPasswordProof = ""
                exportVault(masterPasswordProof: proof)
            }
            Button(L10n("common.cancel"), role: .cancel) {
                exportPasswordProof = ""
            }
        } message: {
            Text(L10n("settings.export.encrypted_alert_mac"))
        }
        .alert(L10n("settings.export.decrypted_title"), isPresented: $confirmDecryptedExport) {
            SecureField(L10n("auth.master_password"), text: $exportPasswordProof)
            Button(L10n("settings.export.decrypted_confirm"), role: .destructive) {
                let proof = exportPasswordProof
                exportPasswordProof = ""
                exportDecryptedJSON(masterPasswordProof: proof)
            }
            Button(L10n("common.cancel"), role: .cancel) {
                exportPasswordProof = ""
            }
        } message: {
            Text(L10n("settings.export.decrypted_alert"))
        }
        .alert(L10n("settings.folders.rename_title"), isPresented: Binding(
            get: { renamingFolder != nil },
            set: { if !$0 { renamingFolder = nil } }
        )) {
            TextField(L10n("settings.folders.name_placeholder"), text: $renameFolderText)
            Button(L10n("common.rename")) {
                if let folder = renamingFolder {
                    model.renameFolder(folder.id, name: renameFolderText)
                }
                renamingFolder = nil
            }
            Button(L10n("common.cancel"), role: .cancel) { renamingFolder = nil }
        }
        .confirmationDialog(
            L10n("settings.folders.delete_confirm_fmt", deletingFolder?.name ?? ""),
            isPresented: Binding(
                get: { deletingFolder != nil },
                set: { if !$0 { deletingFolder = nil } }
            )
        ) {
            Button(L10n("settings.folders.delete_title"), role: .destructive) {
                if let folder = deletingFolder {
                    model.deleteFolder(folder.id)
                }
                deletingFolder = nil
            }
            Button(L10n("common.cancel"), role: .cancel) { deletingFolder = nil }
        } message: {
            Text(L10n("settings.folders.delete_message"))
        }
    }

    @ViewBuilder
    private var generalPane: some View {
        Section {
            Picker(L10n("settings.language.picker"), selection: $l10n.language) {
                Text(ClavigerLanguage.system.displayName).tag(ClavigerLanguage.system)
                Divider()
                ForEach(ClavigerLanguage.supportedLocales) { lang in
                    Text(lang.displayName).tag(lang)
                }
            }
            .accessibilityIdentifier("SettingsLanguagePicker")
        } header: {
            Text(L10n("settings.language.section"))
        } footer: {
            Text(L10n("settings.language.footer_mac"))
        }

        Section(L10n("settings.startup.section")) {
            Toggle(L10n("settings.startup.login"), isOn: Binding(
                get: { startAtLogin },
                set: { enabled in
                    do {
                        if enabled { try SMAppService.mainApp.register() }
                        else { try SMAppService.mainApp.unregister() }
                    } catch {}
                    startAtLogin = SMAppService.mainApp.status == .enabled
                }
            ))
            Toggle(L10n("settings.startup.menubar"), isOn: $prefs.keepRunningInMenuBar)
        }

        Section(L10n("settings.generator.section")) {
            Stepper(L10n("generator.default_length_fmt", prefs.genLength), value: $prefs.genLength, in: 8...128)
            Toggle(L10n("generator.uppercase_letters_az"), isOn: $prefs.genUppercase)
            Toggle(L10n("generator.lowercase_letters_az"), isOn: $prefs.genLowercase)
            Toggle(L10n("generator.digits_09"), isOn: $prefs.genDigits)
            Toggle(L10n("generator.symbols_ex"), isOn: $prefs.genSymbols)
            Toggle(L10n("generator.avoid_ambiguous_chars"), isOn: $prefs.genAvoidAmbiguous)
        }

        Section(L10n("settings.passphrase.section")) {
            Stepper(L10n("generator.words_fmt", prefs.genPassphraseWords), value: $prefs.genPassphraseWords, in: PassphraseOptions.wordCounts)
            Picker(L10n("generator.separator"), selection: $prefs.genPassphraseSeparator) {
                Text(L10n("generator.sep.hyphen")).tag("-")
                Text(L10n("generator.sep.period")).tag(".")
                Text(L10n("generator.sep.space")).tag(" ")
                Text(L10n("generator.sep.underscore")).tag("_")
            }
            Toggle(L10n("generator.capitalize_words"), isOn: $prefs.genPassphraseCapitalize)
        }
    }

    @ViewBuilder
    private var securityPane: some View {
        Section(L10n("settings.biometrics.section")) {
            if model.touchIDCanEnroll || model.touchIDEnrolled {
                Toggle(L10n("auth.unlock_with_touch_id"), isOn: Binding(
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
                Toggle(isOn: $prefs.autoPromptTouchID) {
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                        Text(L10n("settings.biometrics.auto_prompt"))
                        Text(L10n("settings.biometrics.auto_prompt_help"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityIdentifier("settings-auto-prompt-touch-id")
                .disabled(model.pending || !model.touchIDEnrolled)
            } else {
                LabeledContent("Touch ID", value: model.isLocalVault ? L10n("settings.biometrics.unavailable_mac") : L10n("settings.biometrics.unavailable_offline"))
                    .foregroundStyle(.secondary)
            }
        }

        Section(L10n("settings.pin.section")) {
            Picker(L10n("settings.pin.length"), selection: $pinLengthChoice) {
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

            Toggle(L10n("auth.unlock_with_pin"), isOn: Binding(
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
                    SecureField(L10n("auth.enter_pin_fmt", pinLengthChoice.rawValue), text: $newPIN)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: newPIN) {
                            let filtered = PINUnlockCrypto.filterDigits(newPIN, length: pinLengthChoice)
                            if filtered != newPIN { newPIN = filtered }
                        }
                    SecureField(L10n("auth.confirm_pin_fmt", pinLengthChoice.rawValue), text: $confirmPIN)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: confirmPIN) {
                            let filtered = PINUnlockCrypto.filterDigits(confirmPIN, length: pinLengthChoice)
                            if filtered != confirmPIN { confirmPIN = filtered }
                        }
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Button(L10n("settings.pin.save")) {
                            let candidate = newPIN
                            newPIN = ""
                            confirmPIN = ""
                            settingPIN = false
                            model.enrollPIN(candidate, length: pinLengthChoice)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!PINUnlockCrypto.canSavePIN(pin: newPIN, confirm: confirmPIN, length: pinLengthChoice) || model.pending)
                        Button(L10n("common.cancel")) {
                            newPIN = ""
                            confirmPIN = ""
                            settingPIN = false
                            if model.pinEnrolled { pinLengthChoice = model.pinLength }
                        }
                        .disabled(model.pending)
                    }
                    if PINUnlockCrypto.hasConfirmationMismatch(pin: newPIN, confirm: confirmPIN, length: pinLengthChoice) {
                        Text(L10n("auth.pin_mismatch"))
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            } else if model.pinEnrolled {
                Button(L10n("settings.pin.change")) {
                    pinLengthChoice = model.pinLength
                    newPIN = ""
                    confirmPIN = ""
                    settingPIN = true
                }
                .disabled(model.pending)
            }
        }

        if !model.isLocalVault {
            Section(L10n("settings.offline.section")) {
                Toggle(L10n("auth.keep_offline"), isOn: $model.rememberOffline)
                if model.rememberOffline {
                    Button(L10n("settings.offline.remove_sign_out"), role: .destructive) {
                        model.signOut()
                    }
                    .disabled(model.pending)
                }
            }
        }

        Section(L10n("settings.autolock.section")) {
            Picker(L10n("settings.autolock.inactivity"), selection: $prefs.autoLockSeconds) {
                Text(L10n("settings.autolock.immediate")).tag(0)
                Text(L10n("settings.autolock.1m")).tag(60)
                Text(L10n("settings.autolock.5m")).tag(300)
                Text(L10n("settings.autolock.15m")).tag(900)
                Text(L10n("settings.autolock.30m")).tag(1800)
                Text(L10n("settings.autolock.never")).tag(-1)
            }
            Toggle(L10n("settings.autolock.sleep"), isOn: $prefs.lockOnSleep)
            Toggle(L10n("settings.autolock.screen"), isOn: $prefs.lockOnScreenLock)
            Toggle(L10n("settings.autolock.fold"), isOn: $prefs.lockOnFold)
        }

        Section(L10n("settings.clipboard.section")) {
            Picker(L10n("settings.clipboard.clear_after"), selection: $prefs.clipboardClearSeconds) {
                Text(L10n("settings.clipboard.10s")).tag(10)
                Text(L10n("settings.clipboard.30s")).tag(30)
                Text(L10n("settings.autolock.1m")).tag(60)
                Text(L10n("settings.autolock.2m")).tag(120)
                Text(L10n("settings.autolock.never")).tag(0)
            }
            Toggle(L10n("settings.privacy.reveal_on_hover"), isOn: $prefs.revealSecretsOnHover)
                .accessibilityIdentifier("settings-reveal-on-hover")
        }
    }

    @ViewBuilder
    private var autofillPane: some View {
        Section(L10n("settings.quick_access.section")) {
            Toggle(L10n("settings.quick_access.enable"), isOn: $prefs.quickAccessEnabled)
                .onChange(of: prefs.quickAccessEnabled) {
                    QuickAccessController.shared.syncHotkeyRegistration()
                }
            LabeledContent(L10n("settings.quick_access.shortcut")) {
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
                        Button(L10n("settings.quick_access.reset_fmt", QuickAccessShortcut.defaultShortcut.displayString)) {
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
            Text(L10n("settings.quick_access.mas_note"))
                .font(.caption)
                .foregroundStyle(.secondary)
            #else
            Toggle(L10n("settings.quick_access.auto_paste"), isOn: Binding(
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

        Section(L10n("settings.autofill.section")) {
            LabeledContent(L10n("settings.autofill.macos_label")) {
                Button(L10n("settings.autofill.open_system_settings")) {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension") {
                        NSWorkspace.shared.open(url)
                    }
                }
            }
        }

        #if !CLAVIGER_APP_STORE
        Section(L10n("settings.browser_ext.section")) {
            LabeledContent(L10n("settings.browser_ext.bridge")) {
                Text(NativeMessagingBridge.shared.isExtensionConnected ? L10n("settings.browser_ext.connected") : L10n("settings.browser_ext.waiting"))
                    .foregroundStyle(NativeMessagingBridge.shared.isExtensionConnected ? .green : .secondary)
            }
            LabeledContent(L10n("settings.browser_ext.id")) {
                TextField(L10n("settings.browser_ext.id_placeholder"), text: $browserExtensionID)
                    .textFieldStyle(.roundedBorder)
                    .font(.body.monospaced())
                    .onChange(of: browserExtensionID) {
                        UserDefaults.standard.set(browserExtensionID.trimmingCharacters(in: .whitespacesAndNewlines), forKey: "pref.browserExtensionID")
                    }
            }
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button(L10n("settings.browser_ext.install")) {
                    installBrowserNativeHostManifests()
                }
                .disabled(!isValidBrowserExtensionID(browserExtensionID))
                if let helperURL = bundledNativeHostHelperURL() {
                    Button(L10n("settings.browser_ext.reveal")) {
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

        Section(L10n("settings.uri.section")) {
            Picker(L10n("settings.uri.default_detection"), selection: $prefs.defaultURIMatch) {
                Text(L10n("uri.match.base_domain")).tag(0)
                Text(L10n("uri.match.host")).tag(1)
                Text(L10n("uri.match.exact")).tag(3)
            }
        }

        Section(L10n("settings.shortcuts.section")) {
            VStack(spacing: ClavigerMetrics.Spacing.sm) {
                shortcutRow(L10n("settings.quick_access.section"), prefs.quickAccessShortcut.displayString)
                shortcutRow(L10n("item.action.new"), "⌘N")
                shortcutRow(L10n("app.menu.find_in_vault"), "⌘F")
                shortcutRow(L10n("app.menu.sync_vault"), "⌘R")
                shortcutRow(L10n("vault.toolbar.generator"), "⌘G")
                shortcutRow(L10n("app.menu.lock_vault"), "⌘L")
                shortcutRow(L10n("app.menu.copy_username"), "⌥⌘U")
                shortcutRow(L10n("app.menu.copy_password"), "⇧⌘C")
                shortcutRow(L10n("app.menu.copy_otp"), "⌥⌘C")
                shortcutRow(L10n("item.action.edit"), "⌘E")
                shortcutRow(L10n("nav.settings"), "⌘,")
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
            browserHostStatus = L10n("settings.browser_ext.err_invalid_id")
            return
        }
        guard let helperURL = bundledNativeHostHelperURL() else {
            browserHostStatus = L10n("settings.browser_ext.err_missing_helper")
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
            browserHostStatus = L10n("settings.browser_ext.err_serialize")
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
            ? L10nPlural("browser_host.installed.count", count: installedCount)
            : L10n("settings.browser_ext.err_write")
    }
    #endif

    @ViewBuilder
    private var syncAccountPane: some View {
        if model.isLocalVault {
            Section(L10n("auth.local.file_header")) {
                let fileName = model.localVaultURL?.lastPathComponent ?? model.email
                LabeledContent(L10n("common.file")) {
                    Text(fileName)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(fileName)
                }
                if let url = model.localVaultURL {
                    let dirPath = url.deletingLastPathComponent().path
                    LabeledContent(L10n("common.location")) {
                        Text(dirPath)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .help(dirPath)
                    }
                    Button(L10n("settings.account.reveal_finder"), systemImage: "folder") {
                        NSWorkspace.shared.activateFileViewerSelecting([url])
                    }
                }
            }
            Section(L10n("vault.toolbar.sync")) {
                Button(L10n("vault.toolbar.sync_now"), systemImage: "arrow.clockwise", action: model.sync)
                    .disabled(model.pending)
            }
            Section {
                Button(L10n("auth.local.close_vault"), role: .destructive, action: model.signOut)
                    .disabled(model.pending)
            }
        } else {
            Section(L10n("settings.account.section")) {
                let emailText = model.email.isEmpty ? "—" : model.email
                LabeledContent(L10n("item.field.email")) {
                    Text(emailText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(emailText)
                }
                let serverText = model.server.isEmpty ? "—" : model.server
                LabeledContent(L10n("settings.account.server")) {
                    Text(serverText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(serverText)
                }
                if let serverURL = URL(string: model.server), !model.server.isEmpty {
                    Button(L10n("settings.account.open_web_vault"), systemImage: "safari") {
                        NSWorkspace.shared.open(serverURL)
                    }
                }
            }

            Section(L10n("vault.toolbar.sync")) {
                if let vault = model.vault {
                    LabeledContent(L10n("common.status"), value: vault.stale ? L10n("vault.status.offline_snapshot") : L10n("vault.status.connected_synced"))
                    LabeledContent(L10n("settings.account.last_sync"), value: ClavigerL10n.formatDate(vault.lastSync, dateStyle: .medium, timeStyle: .short))
                }
                Toggle(L10n("settings.account.live_sync_ws"), isOn: Binding(
                    get: { model.liveSync },
                    set: { model.liveSync = $0 }
                ))
                Button(L10n("vault.toolbar.sync_now"), systemImage: "arrow.clockwise", action: model.sync)
                    .disabled(model.pending)
            }

            Section {
                Button(L10n("app.menu.sign_out"), role: .destructive, action: model.signOut)
                    .disabled(model.pending)
            }
        }
    }

    @ViewBuilder
    private var dataFoldersPane: some View {
        Section(L10n("nav.folders")) {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                TextField(L10n("settings.folders.new_placeholder"), text: $newFolderName)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        let name = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !name.isEmpty, !model.pending else { return }
                        model.createFolder(name: name)
                        newFolderName = ""
                    }
                Button(L10n("common.create")) {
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
                Text(L10n("settings.folders.empty"))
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
                            title: L10n("settings.folders.rename_title"),
                            systemName: "pencil",
                            helpText: L10n("settings.folders.rename_title")
                        ) {
                            renameFolderText = folder.name
                            renamingFolder = folder
                        }
                        .disabled(model.pending)
                        ClavigerIconButton(
                            title: L10n("settings.folders.delete_title"),
                            systemName: "trash",
                            helpText: L10n("settings.folders.delete_title")
                        ) {
                            deletingFolder = folder
                        }
                        .disabled(model.pending)
                    }
                    .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                }
            }
        }

        Section(L10n("settings.import_export.section")) {
            HStack(alignment: .center, spacing: ClavigerMetrics.Spacing.md) {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Label(L10n("import.title"), systemImage: "square.and.arrow.down.on.square")
                        .font(.body)
                    Text(L10n("settings.import.caption"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: ClavigerMetrics.Spacing.md)
                Button(L10n("import.drop.choose")) {
                    model.activity()
                    model.importWizardOpen = true
                }
                .buttonStyle(.bordered)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(model.pending)
                .accessibilityIdentifier("SettingsImportVaultButton")
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)

            HStack(alignment: .center, spacing: ClavigerMetrics.Spacing.md) {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Label(L10n("settings.export.encrypted_title"), systemImage: "lock.doc")
                        .font(.body)
                    Text(L10n("settings.export.encrypted_caption"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: ClavigerMetrics.Spacing.md)
                Button(L10n("settings.export.encrypted_confirm_ios")) {
                    exportPasswordProof = ""
                    confirmExport = true
                }
                .buttonStyle(.bordered)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(model.pending)
                .accessibilityIdentifier("SettingsExportEncryptedVaultButton")
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)

            HStack(alignment: .center, spacing: ClavigerMetrics.Spacing.md) {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Label(L10n("settings.export.decrypted_title"), systemImage: "doc.plaintext")
                        .font(.body)
                    Text(L10n("settings.export.decrypted_caption"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: ClavigerMetrics.Spacing.md)
                Button(L10n("settings.export.decrypted_confirm_ios")) {
                    exportPasswordProof = ""
                    confirmDecryptedExport = true
                }
                .buttonStyle(.bordered)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(model.pending)
                .accessibilityIdentifier("SettingsExportDecryptedJSONButton")
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)

            HStack(alignment: .center, spacing: ClavigerMetrics.Spacing.md) {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Label(L10n("settings.export.emergency_button"), systemImage: "doc.richtext")
                        .font(.body)
                    Text(L10n("settings.export.emergency_caption"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: ClavigerMetrics.Spacing.md)
                Button(L10n("settings.export.emergency_save_prompt")) {
                    exportEmergencyKitPDF()
                }
                .buttonStyle(.bordered)
                .fixedSize(horizontal: true, vertical: false)
                .disabled(model.pending)
                .accessibilityIdentifier("SettingsExportEmergencyKitButton")
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)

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
        Section(L10n("settings.dev.mas_section")) {
            Text(L10n("settings.dev.mas_supported"))
                .font(.callout)
            Text(L10n("settings.dev.mas_note"))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        #else
        Section(L10n("settings.dev.ssh_section")) {
            LabeledContent(L10n("settings.dev.socket_path")) {
                Text(SSHKeySupport.defaultAgentSocketPath)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
            }
            LabeledContent(L10n("common.status")) {
                HStack(spacing: ClavigerMetrics.Spacing.xs) {
                    Circle()
                        .fill(sshAgentActive ? Color.green : Color.secondary)
                        .frame(width: ClavigerMetrics.Spacing.sm, height: ClavigerMetrics.Spacing.sm)
                    Text(sshAgentActive ? L10n("settings.dev.active") : L10n("settings.dev.not_running"))
                        .foregroundStyle(sshAgentActive ? .primary : .secondary)
                }
            }
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button(
                    copiedSSHSnippet ? L10n("settings.dev.copied_ssh") : L10n("settings.dev.copy_ssh"),
                    systemImage: copiedSSHSnippet ? "checkmark" : "doc.on.doc"
                ) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(SSHKeySupport.shellExportSnippet, forType: .string)
                    copiedSSHSnippet = true
                    copyFeedbackTasks["ssh"]?.cancel()
                    copyFeedbackTasks["ssh"] = Task {
                        try? await Task.sleep(for: .seconds(1.8))
                        guard !Task.isCancelled else { return }
                        copiedSSHSnippet = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("CopySSHAuthSockButton")

                Button(L10n("settings.dev.refresh_status"), systemImage: "arrow.clockwise") {
                    sshAgentActive = SSHKeySupport.isAgentSocketActive()
                }
                .buttonStyle(.bordered)
            }
            Text(SSHKeySupport.shellExportSnippet)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }

        Section(L10n("settings.dev.cli_section")) {
            LabeledContent(L10n("settings.dev.socket_path")) {
                Text(BiometricCLIBridge.shared.socketPath)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
            }
            Toggle(L10n("settings.dev.cli_toggle"), isOn: Binding(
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
                    copiedCLISnippet ? L10n("settings.dev.copied_cli") : L10n("settings.dev.copy_cli"),
                    systemImage: copiedCLISnippet ? "checkmark" : "terminal"
                ) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString("claviger-cli list --biometric", forType: .string)
                    copiedCLISnippet = true
                    copyFeedbackTasks["cli"]?.cancel()
                    copyFeedbackTasks["cli"] = Task {
                        try? await Task.sleep(for: .seconds(1.8))
                        guard !Task.isCancelled else { return }
                        copiedCLISnippet = false
                    }
                }
                .buttonStyle(.bordered)

                Button(L10n("settings.dev.revoke_grants"), systemImage: "hand.raised") {
                    BiometricCLIBridge.shared.revokeAllGrants()
                    exportMessage = L10n("settings.dev.revoked_msg")
                }
                .buttonStyle(.bordered)
                .disabled(!biometricCLIRunning)
            }
            Text(L10n("settings.dev.cli_caption"))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        #endif
    }

    private func exportEmergencyKitPDF() {
        let savePanel = NSSavePanel()
        savePanel.allowedContentTypes = [.pdf]
        savePanel.nameFieldStringValue = "Claviger-Emergency-Kit.pdf"
        savePanel.prompt = L10n("settings.export.emergency_save_prompt")
        guard savePanel.runModal() == .OK, let destination = savePanel.url else { return }

        var chosenKeyfile: URL?
        if model.isLocalVault {
            let alert = NSAlert()
            alert.messageText = L10n("settings.export.emergency_keyfile_title")
            alert.informativeText = L10n("settings.export.emergency_keyfile_msg")
            alert.addButton(withTitle: L10n("settings.export.emergency_skip_keyfile"))
            alert.addButton(withTitle: L10n("settings.export.emergency_attach_keyfile"))
            if alert.runModal() == .alertSecondButtonReturn {
                let openPanel = NSOpenPanel()
                openPanel.canChooseDirectories = false
                openPanel.allowsMultipleSelection = false
                openPanel.prompt = L10n("settings.export.emergency_attach_prompt")
                if openPanel.runModal() == .OK {
                    chosenKeyfile = openPanel.url
                }
            }
        }

        do {
            try model.exportEmergencyKitPDF(to: destination, keyfileURL: chosenKeyfile)
            exportMessage = L10n("settings.export.emergency_saved_fmt", destination.lastPathComponent)
        } catch {
            exportMessage = error.localizedDescription
        }
    }

    @ViewBuilder
    private var aboutPane: some View {
        Section(L10n("settings.about.version_build")) {
            LabeledContent(L10n("settings.about.version")) {
                Text(ClavigerBuildInfo.version)
                    .monospacedDigit()
                    .textSelection(.enabled)
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            .accessibilityIdentifier("SettingsAboutVersionRow")

            LabeledContent(L10n("settings.about.build")) {
                Text(ClavigerBuildInfo.buildNumber)
                    .monospacedDigit()
                    .textSelection(.enabled)
            }
            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            .accessibilityIdentifier("SettingsAboutBuildRow")

            if !ClavigerBuildInfo.gitSHA.isEmpty {
                LabeledContent(L10n("settings.about.commit")) {
                    Text(ClavigerBuildInfo.gitSHA)
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                }
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                .accessibilityIdentifier("SettingsAboutCommitRow")
            }

            Button(
                copiedVersion ? L10n("settings.about.copied_version") : L10n("settings.about.copy_version"),
                systemImage: copiedVersion ? "checkmark" : "doc.on.doc"
            ) {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(ClavigerBuildInfo.copyableSummary, forType: .string)
                copiedVersion = true
                copyFeedbackTasks["version"]?.cancel()
                copyFeedbackTasks["version"] = Task {
                    try? await Task.sleep(for: .seconds(2))
                    guard !Task.isCancelled else { return }
                    copiedVersion = false
                }
            }
            .accessibilityIdentifier("SettingsCopyVersionButton")
        }

        Section(L10n("settings.about.author_source")) {
            LabeledContent(L10n("settings.about.author")) {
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

        Section(L10n("settings.about.engine_caps")) {
            LabeledContent(L10n("settings.about.ui_shell"), value: L10n("settings.about.ui_shell_value"))
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            LabeledContent(L10n("settings.about.crypto_engine"), value: L10n("settings.about.crypto_engine_value"))
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            LabeledContent(L10n("settings.about.server_compat"), value: L10n("settings.about.server_compat_value"))
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
        }
    }

    private func exportVault(masterPasswordProof: String) {
        guard model.vault != nil, !masterPasswordProof.isEmpty else {
            exportMessage = L10n("settings.export.master_required")
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.data]
        panel.allowsOtherFileTypes = true
        panel.nameFieldStringValue = "claviger-vault-backup.claviger"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        exportMessage = L10n("settings.export.encrypting")
        Task {
            do {
                let report = try await model.exportEncryptedVault(to: url, masterPasswordProof: masterPasswordProof)
                exportMessage = L10n("settings.export.done_encrypted_fmt", report.activeCount, report.inactiveCount, report.folderCount, url.lastPathComponent)
            } catch {
                exportMessage = L10n("settings.export.failed_fmt", error.localizedDescription)
            }
        }
    }

    private func exportDecryptedJSON(masterPasswordProof: String) {
        guard model.vault != nil, !masterPasswordProof.isEmpty else {
            exportMessage = L10n("settings.export.master_required")
            return
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.allowsOtherFileTypes = true
        panel.nameFieldStringValue = "claviger-vault-export.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        exportMessage = L10n("settings.export.exporting_json")
        Task {
            do {
                let report = try await model.exportDecryptedVaultJSON(to: url, masterPasswordProof: masterPasswordProof)
                exportMessage = L10n("settings.export.done_decrypted_fmt", report.activeCount, report.inactiveCount, report.folderCount, url.lastPathComponent)
            } catch {
                exportMessage = L10n("settings.export.failed_fmt", error.localizedDescription)
            }
        }
    }
}

private struct ShortcutRecorderButton: View {
    @Binding var shortcut: QuickAccessShortcut
    @State private var recording = false
    @State private var monitor: Any?

    var body: some View {
        Button(recording ? L10n("settings.quick_access.press_shortcut") : shortcut.displayString) {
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
