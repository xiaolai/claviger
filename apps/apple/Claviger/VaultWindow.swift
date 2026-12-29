import AppKit
import ClavigerCore
import SwiftUI
import UniformTypeIdentifiers

private enum SidebarDestination: Hashable {
    case all
    case favorites
    case kind(ItemKind)
    case folder(UUID)
    case collection(UUID)
    case tag(String)
    case vaultHealth
    case archive
    case trash
    case settings
}

private struct LifecycleTarget: Identifiable {
    let id: UUID
    let vaultID: UUID?
    let action: ItemLifecycleAction
}

private struct EditItemTarget: Identifiable {
    let id: UUID
    let vaultID: UUID?
}

private struct LargeTypePayload: Identifiable {
    let id = UUID()
    let title: String
    let value: String
}

private struct BulkRepromptTarget: Identifiable {
    let id = UUID()
    let refs: [WorkspaceItemRef]
    let folderID: UUID?
    let count: Int
}

struct VaultWindow: View {
    @Bindable var model: VaultModel
    @Bindable private var l10n = ClavigerLocalizationStore.shared
    @State private var sidebar: SidebarDestination = .all
    @State private var sidebarSelection: SidebarDestination? = .all
    @State private var settingsCategory: SettingsCategory = .general
    @State private var search = ""
    @State private var searchPresented = false
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var localMode = false
    @State private var localCreating = false
    @State private var selectedLocalURL: URL?
    @State private var selectedKeyfileURL: URL?
    @State private var showPassword = false
    @State private var authenticator = ""
    @State private var pinEntry = ""
    @State private var selectedInactive: WorkspaceItemRef?
    @State private var editItemTarget: EditItemTarget?
    @State private var largeTypePayload: LargeTypePayload?
    @State private var pendingLargeTypeRef: WorkspaceItemRef?
    @State private var filteredItems: [ItemSummary] = []
    @State private var omniResponse: OmniSearchResponse = .empty
    @State private var omniHitsByRef: [WorkspaceItemRef: OmniSearchHit] = [:]
    @State private var lifecycleTarget: LifecycleTarget?
    @State private var permanentDeleteTarget: WorkspaceInactiveItem?
    @State private var confirmEmptyTrash = false
    @State private var dropTargetedFolderID: UUID?
    @State private var bulkRepromptTarget: BulkRepromptTarget?
    @State private var bulkRepromptPassword = ""
    @State private var bulkRepromptError: String?
    @State private var bulkRepromptSubmitting = false
    @State private var didAutoTriggerTouchID = false
    @AppStorage("pref.autoPromptTouchID") private var autoPromptTouchID = false
    @State private var syncStatusPopover = false
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @FocusState private var passwordFocused: Bool

    var body: some View {
        Group {
            switch model.phase {
            case .starting:
                ProgressView(L10n("auth.loading_vault"))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .signedOut, .locked:
                signInForm
            case .open:
                vaultPane
            }
        }
        .onChange(of: model.phase) {
            showPassword = false
            if model.phase == .open {
                confirmPassword = ""
                selectedKeyfileURL = nil
                password = ""
                authenticator = ""
                didAutoTriggerTouchID = false
                recomputeFilteredItems()
            } else {
                sidebar = .all
                sidebarSelection = .all
                search = ""
                if searchPresented { searchPresented = false }
                selectedInactive = nil
                editItemTarget = nil
                largeTypePayload = nil
                pendingLargeTypeRef = nil
                filteredItems = []
                omniResponse = .empty
                omniHitsByRef = [:]
                lifecycleTarget = nil
                dropTargetedFolderID = nil
                bulkRepromptTarget = nil
                bulkRepromptPassword = ""
                bulkRepromptError = nil
                bulkRepromptSubmitting = false
                if model.generatorOpen { model.generatorOpen = false }
                if model.newItemOpen { model.newItemOpen = false }
                if model.importWizardOpen { model.importWizardOpen = false }
                if model.mountVaultSheetOpen { model.mountVaultSheetOpen = false }
                if model.editItemTarget != nil { model.editItemTarget = nil }
                if model.archiveItemTarget != nil { model.archiveItemTarget = nil }
                if model.largeTypeItemTarget != nil { model.largeTypeItemTarget = nil }
                if model.phase == .signedOut {
                    localMode = false
                    localCreating = false
                    selectedLocalURL = nil
                    selectedKeyfileURL = nil
                    confirmPassword = ""
                    password = ""
                    authenticator = ""
                    didAutoTriggerTouchID = false
                }
            }
        }
        .onChange(of: model.editItemTarget) {
            if let target = model.editItemTarget {
                editItemTarget = EditItemTarget(id: target.itemID, vaultID: target.vaultID)
                model.editItemTarget = nil
            }
        }
        .onChange(of: model.archiveItemTarget) {
            if let target = model.archiveItemTarget {
                lifecycleTarget = LifecycleTarget(id: target.itemID, vaultID: target.vaultID, action: .archive)
                model.archiveItemTarget = nil
            }
        }
        .onChange(of: model.largeTypeItemTarget) {
            if let target = model.largeTypeItemTarget {
                model.largeTypeItemTarget = nil
                if model.detail?.summary.id == target.itemID, model.detailVaultID == target.vaultID, let shown = model.revealed["password"] {
                    pendingLargeTypeRef = nil
                    largeTypePayload = LargeTypePayload(title: L10n("item.field.password"), value: shown)
                } else {
                    pendingLargeTypeRef = target
                    model.request(.reveal(field: "password"), item: target.itemID, vaultID: target.vaultID, useExplicitVaultID: true)
                }
            }
        }
        .onChange(of: model.revealed["password"]) {
            guard let target = pendingLargeTypeRef,
                  model.workspaceSelection == target || (model.detail?.summary.id == target.itemID && model.detailVaultID == target.vaultID),
                  let value = model.revealed["password"] else { return }
            pendingLargeTypeRef = nil
            largeTypePayload = LargeTypePayload(title: L10n("item.field.password"), value: value)
        }
        #if CLAVIGER_FIXTURE_BUILD
        .onChange(of: model.fixtureRouteRequest) {
            largeTypePayload = nil
            bulkRepromptTarget = nil
            lifecycleTarget = nil
            editItemTarget = nil
            if model.fixtureActiveRoute == .settings {
                sidebar = .settings
                sidebarSelection = .settings
            } else if model.fixtureActiveRoute == .vault
                        || model.fixtureActiveRoute == .itemDetail
                        || model.fixtureActiveRoute == .attachmentProof {
                sidebar = .all
                sidebarSelection = .all
                search = ""
                recomputeFilteredItems()
            } else if model.fixtureActiveRoute == .itemEdit {
                sidebar = .all
                sidebarSelection = .all
                editItemTarget = EditItemTarget(id: FaberRoute.SyntheticVault.githubID, vaultID: nil)
            } else if model.fixtureActiveRoute == .largeType {
                sidebar = .all
                sidebarSelection = .all
                largeTypePayload = LargeTypePayload(
                    title: L10n("item.field.password"),
                    value: model.fixtureEmptyRequested ? "" : "gH9!kLm2#pQ7$zX4"
                )
            } else if model.fixtureActiveRoute == .bulkMove {
                sidebar = .all
                sidebarSelection = .all
                let refs = model.fixtureEmptyRequested ? [] : [FaberRoute.SyntheticVault.items[0].workspaceKey]
                bulkRepromptTarget = BulkRepromptTarget(
                    refs: refs,
                    folderID: model.fixtureEmptyRequested ? nil : FaberRoute.SyntheticVault.workFolderID,
                    count: refs.count
                )
            } else if model.fixtureActiveRoute == .itemLifecycle {
                sidebar = .all
                sidebarSelection = .all
                lifecycleTarget = LifecycleTarget(id: FaberRoute.SyntheticVault.githubID, vaultID: nil, action: .archive)
            }
            if model.fixtureNarrowRequested,
               let mainWindow = NSApp.windows.first(where: { ClavigerAppDelegate.isMainVaultWindow($0) }) {
                mainWindow.setContentSize(CGSize(
                    width: ClavigerMetrics.Window.minLockedWidth,
                    height: ClavigerMetrics.Window.minHeight
                ))
            }
        }
        .sheet(isPresented: $model.fixtureSyncConflictOpen) {
            FixtureSyncConflictSheet(model: model)
        }
        .sheet(isPresented: $model.fixtureAutoFillOpen) {
            FixtureAutoFillSheet(model: model)
        }
        .onReceive(NotificationCenter.default.publisher(for: FixtureSoakNotification.setUIState)) { note in
            if let category = note.userInfo?["sidebar"] as? String {
                switch category {
                case "all": sidebar = .all; sidebarSelection = .all
                case "favorites": sidebar = .favorites; sidebarSelection = .favorites
                case "logins": sidebar = .kind(.login); sidebarSelection = .kind(.login)
                case "notes": sidebar = .kind(.note); sidebarSelection = .kind(.note)
                case "archive": sidebar = .archive; sidebarSelection = .archive
                case "trash": sidebar = .trash; sidebarSelection = .trash
                case "settings": sidebar = .settings; sidebarSelection = .settings
                default: break
                }
            }
            if let settingsCat = note.userInfo?["settingsCategory"] as? String {
                switch settingsCat {
                case "general": settingsCategory = .general
                case "security": settingsCategory = .security
                default: break
                }
            }
            if let query = note.userInfo?["search"] as? String {
                search = query
            }
        }
        #endif
        .sheet(item: $model.verification, onDismiss: model.cancelPrompt) { verification in
            VerificationView(verification: verification) { password in
                model.authorize(password, verification: verification)
            }
            .interactiveDismissDisabled()
            .environment(model)
        }
        .sheet(isPresented: $model.generatorOpen, onDismiss: { model.generatedPassword = "" }) {
            GeneratorView(model: model)
        }
        .sheet(isPresented: $model.newItemOpen, onDismiss: {
            if model.pendingOTPAuthPayload != nil,
               model.phase == .open,
               model.vault?.itemCreation == .available {
                Task { @MainActor in
                    if model.pendingOTPAuthPayload != nil,
                       model.phase == .open,
                       model.vault?.itemCreation == .available,
                       !model.newItemOpen {
                        model.newItemOpen = true
                    }
                }
            }
        }) {
            NewItemSheet(model: model, initialOTPAuth: model.pendingOTPAuthPayload)
        }
        .onChange(of: model.vault?.itemCreation) { _, state in
            if state == .available,
               model.pendingOTPAuthPayload != nil,
               model.phase == .open,
               !model.newItemOpen {
                model.newItemOpen = true
            }
        }
        .sheet(isPresented: $model.importWizardOpen) {
            VaultImportWizardSheet(model: model)
        }
        .sheet(isPresented: $model.mountVaultSheetOpen) {
            MountLocalVaultSheet(model: model)
        }
        .sheet(item: $editItemTarget) { target in
            EditItemSheet(model: model, itemID: target.id, vaultID: target.vaultID)
        }
        .sheet(item: $lifecycleTarget) { target in
            LifecycleItemSheet(model: model, itemID: target.id, vaultID: target.vaultID, action: target.action)
        }
        .sheet(item: $largeTypePayload) { payload in
            LargeTypeSheet(title: payload.title, value: payload.value, onCopy: model.copySecret)
        }
        .sheet(item: $bulkRepromptTarget) { target in
            BulkMoveRepromptSheet(
                count: target.count,
                isRemove: target.folderID == nil,
                password: $bulkRepromptPassword,
                errorText: bulkRepromptError,
                submitting: bulkRepromptSubmitting,
                onCancel: {
                    bulkRepromptTarget = nil
                    bulkRepromptPassword = ""
                    bulkRepromptError = nil
                    bulkRepromptSubmitting = false
                },
                onConfirm: {
                    let entered = bulkRepromptPassword
                    guard !entered.isEmpty, !bulkRepromptSubmitting else { return }
                    bulkRepromptSubmitting = true
                    bulkRepromptError = nil
                    Task { @MainActor in
                        defer { bulkRepromptSubmitting = false }
                        do {
                            _ = try await model.bulkMoveFolder(refs: target.refs, to: target.folderID, passwordProof: entered)
                            bulkRepromptTarget = nil
                            bulkRepromptPassword = ""
                            bulkRepromptError = nil
                        } catch PilotError.wrongPassword {
                            bulkRepromptError = PilotError.wrongPassword.errorDescription
                        } catch {
                            bulkRepromptError = (error as? PilotError)?.errorDescription ?? L10n("common.generic_error")
                        }
                    }
                }
            )
        }
        .confirmationDialog(
            L10n("item.delete_perm.title_fmt", permanentDeleteTarget?.item.name ?? ""),
            isPresented: Binding(
                get: { permanentDeleteTarget != nil },
                set: { if !$0 { permanentDeleteTarget = nil } }
            )
        ) {
            Button(L10n("item.action.delete_permanently"), role: .destructive) {
                if let entry = permanentDeleteTarget {
                    model.permanentDelete(entry.item.id, vaultID: entry.vaultID)
                    if selectedInactive == entry.id { selectedInactive = nil }
                }
                permanentDeleteTarget = nil
            }
            Button(L10n("common.cancel"), role: .cancel) { permanentDeleteTarget = nil }
        } message: {
            Text(L10n("item.delete_perm.message"))
        }
        .confirmationDialog(L10n("item.trash.empty.title"), isPresented: $confirmEmptyTrash) {
            let trashedTargets = permanentlyDeletableTrashTargets
            let totalTrashCount = trashedTargets.count
            Button(L10n("item.trash.empty.button_fmt", totalTrashCount), role: .destructive) {
                model.emptyTrash(targets: trashedTargets)
                selectedInactive = nil
            }
            Button(L10n("common.cancel"), role: .cancel) {}
        } message: {
            Text(L10nPlural("trash.empty_confirm.message.count", count: permanentlyDeletableTrashTargets.count))
        }
    }

    private var signInForm: some View {
        let online = model.phase == .signedOut || model.showOnlineSignIn
        let isLocalFlow = (online && model.phase == .signedOut && localMode)
        return VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xl) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .interpolation(.high)
                .frame(width: ClavigerMetrics.Icon.appLg, height: ClavigerMetrics.Icon.appLg)
                .accessibilityHidden(true)
            Text(online ? (isLocalFlow ? L10n("auth.title.local_vault") : L10n("auth.title.sign_in")) : L10n("auth.title.unlock"))
                .font(.largeTitle.bold())
            if model.phase == .locked && !model.email.isEmpty {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Text(model.email).foregroundStyle(.secondary)
                    if model.isLocalVault, let url = model.localVaultURL {
                        Text(url.deletingLastPathComponent().path)
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
            }
            if online && model.phase == .signedOut {
                Picker(L10n("auth.mode"), selection: $localMode) {
                    Text(L10n("auth.mode.server")).tag(false)
                    Text(L10n("auth.mode.local_file")).tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.md) {
                if isLocalFlow {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Button(L10n("auth.local.create_new_ellipsis"), systemImage: "doc.badge.plus") {
                            chooseLocalVaultToCreate()
                        }
                        Button(L10n("auth.local.open_existing_ellipsis"), systemImage: "folder") {
                            chooseLocalVaultToOpen()
                        }
                    }
                    if let url = selectedLocalURL {
                        Label(url.lastPathComponent, systemImage: "lock.doc")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                if isLocalFlow || (model.phase == .locked && model.isLocalVault) {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Button(L10n("auth.local.use_keyfile"), systemImage: "key.horizontal") {
                            chooseKeyfileToOpen()
                        }
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        if isLocalFlow && localCreating {
                            Button(L10n("auth.local.generate_keyfile"), systemImage: "key.badge.plus") {
                                chooseKeyfileToGenerate()
                            }
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        }
                        if let kf = selectedKeyfileURL {
                            Label(kf.lastPathComponent, systemImage: "checkmark.shield")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            ClavigerIconButton(
                                title: L10n("auth.local.remove_keyfile"),
                                systemName: "xmark.circle.fill",
                                helpText: L10n("auth.local.remove_keyfile")
                            ) {
                                selectedKeyfileURL = nil
                            }
                        }
                    }
                } else if online && model.phase == .signedOut {
                    TextField(L10n("auth.server_address"), text: $model.server, prompt: Text(verbatim: "https://claviger.pro"))
                        .clavigerLTRData()
                        .accessibilityIdentifier("server-address")
                    TextField(L10n("auth.email_address"), text: $model.email)
                        .clavigerLTRData()
                        .accessibilityIdentifier("email-address")
                }
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    if showPassword {
                        TextField(L10n("auth.master_password"), text: $password)
                            .accessibilityIdentifier("master-password")
                            .focused($passwordFocused)
                            .onSubmit { submit(online: online) }
                    } else {
                        SecureField(L10n("auth.master_password"), text: $password)
                        .clavigerLTRData()
                            .accessibilityIdentifier("master-password")
                            .focused($passwordFocused)
                            .onSubmit { submit(online: online) }
                    }
                    ClavigerIconButton(
                        title: showPassword ? L10n("auth.hide_master_password") : L10n("auth.show_master_password"),
                        systemName: showPassword ? "eye.slash" : "eye",
                        helpText: showPassword ? L10n("auth.hide_master_password") : L10n("auth.show_master_password"),
                        isEmphasized: showPassword
                    ) {
                        showPassword.toggle()
                        passwordFocused = true
                    }
                    if !online && model.touchIDEnrolled {
                        Button(action: model.unlockWithTouchID) {
                            Image(systemName: "touchid")
                        }
                        .buttonStyle(.bordered)
                        .keyboardShortcut("t", modifiers: [.command])
                        .accessibilityLabel(L10n("auth.unlock_with_touch_id"))
                        .accessibilityIdentifier("unlock-touch-id")
                        .help(L10n("qa.touch_id_help"))
                        .disabled(model.pending || !model.touchIDHardwareAvailable)
                    }
                }
                if !online && model.touchIDEnrolled && model.touchIDHardwareAvailable {
                    Text(model.isTouchIDPromptActive ? L10n("qa.footer.listening_touch_id") : L10n("auth.touch_id.return_hint"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("unlock-touch-id-hint")
                }
                if isLocalFlow && localCreating {
                    SecureField(L10n("auth.confirm_master_password"), text: $confirmPassword)
                        .clavigerLTRData()
                        .onSubmit { submit(online: online) }
                }
                if !isLocalFlow && online && model.showAuthenticator {
                    TextField(L10n("auth.authenticator_code"), text: $authenticator)
                        .accessibilityIdentifier("authenticator-code")
                        .onSubmit { submit(online: online) }
                }
                if !isLocalFlow && online {
                    Toggle(L10n("auth.keep_offline"), isOn: $model.rememberOffline)
                    if !model.showAuthenticator {
                        Button(L10n("auth.use_authenticator_code")) { model.showAuthenticator = true }
                            .buttonStyle(.link)
                    }
                }
            }
            .controlSize(.large)
            if !online && model.pinEnrolled {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    SecureField(L10n("auth.enter_pin_fmt", model.pinLength.rawValue), text: $pinEntry)
                        .clavigerLTRData()
                        .textFieldStyle(.roundedBorder)
                        .accessibilityIdentifier("unlock-pin-field")
                        .onChange(of: pinEntry) {
                            let digits = String(pinEntry.filter(\.isNumber).prefix(model.pinLength.rawValue))
                            if digits != pinEntry { pinEntry = digits }
                            if pinEntry.count == model.pinLength.rawValue {
                                let code = pinEntry
                                pinEntry = ""
                                model.unlockWithPIN(code)
                            }
                        }
                        .onSubmit {
                            let code = pinEntry
                            pinEntry = ""
                            model.unlockWithPIN(code)
                        }
                    Button(L10n("auth.unlock_with_pin")) {
                        let code = pinEntry
                        pinEntry = ""
                        model.unlockWithPIN(code)
                    }
                    .accessibilityIdentifier("unlock-pin-button")
                    .disabled(model.pending || !PINUnlockCrypto.isValidPIN(pinEntry, length: model.pinLength))
                }
                .controlSize(.large)
            }
            if let alert = model.alert { message(alert) }
            HStack {
                let primaryLabel = isLocalFlow ? (localCreating ? L10n("auth.local.create_button") : L10n("auth.local.open_button")) : (online ? L10n("auth.sign_in") : L10n("auth.unlock"))
                let localDisabled = isLocalFlow && (selectedLocalURL == nil || (localCreating && password != confirmPassword))
                #if CLAVIGER_FIXTURE_BUILD
                let submitDisabled = model.fixtureRouteActive ? false : (model.pending || password.isEmpty || localDisabled)
                #else
                let submitDisabled = model.pending || password.isEmpty || localDisabled
                #endif
                Button(primaryLabel) { submit(online: online) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityIdentifier("unlock-submit-button")
                    .disabled(submitDisabled)
                if model.pending { ProgressView().controlSize(.small) }
                Spacer()
                if model.phase == .locked {
                    if !model.isLocalVault {
                        Button(online ? L10n("auth.unlock_offline") : L10n("auth.sign_in_online")) {
                            model.showOnlineSignIn.toggle()
                            model.alert = nil
                        }
                        .disabled(model.pending || model.server.isEmpty)
                    }
                    Button(model.isLocalVault ? L10n("auth.local.close_vault") : L10n("app.menu.sign_out")) { model.signOut() }
                        .disabled(model.pending)
                }
            }
            Text(ClavigerBuildInfo.displayString)
                .font(.caption)
                .foregroundStyle(.tertiary)
                .padding(.top, ClavigerMetrics.Spacing.xs)
        }
        .frame(maxWidth: ClavigerMetrics.Sheet.authFormMaxWidth)
        .padding(ClavigerMetrics.Spacing.xxl)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Text("Claviger")
                    .font(.headline.bold())
                    .foregroundStyle(.primary)
            }
            .hideSharedBackgroundIfAvailable()
        }
        .onAppear {
            passwordFocused = true
            triggerBiometricAutoPromptIfReady(online: online)
        }
        .onChange(of: model.touchIDEnrolled) {
            triggerBiometricAutoPromptIfReady(online: online)
        }
        .onChange(of: model.phase) {
            if model.phase != .locked {
                didAutoTriggerTouchID = false
            } else {
                triggerBiometricAutoPromptIfReady(online: online)
            }
        }
        .onChange(of: model.pending) {
            if !model.pending {
                triggerBiometricAutoPromptIfReady(online: online)
            }
        }
        #if os(macOS)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            triggerBiometricAutoPromptIfReady(online: online)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            triggerBiometricAutoPromptIfReady(online: online)
        }
        #endif
        .onChange(of: model.alert) {
            if model.alert != nil, model.phase == .locked || model.phase == .signedOut {
                passwordFocused = true
            }
        }
    }

    private func triggerBiometricAutoPromptIfReady(online: Bool) {
        #if os(macOS)
        let keyWindow = NSApp.keyWindow
        let mainWindowIsKey = keyWindow.map { ClavigerAppDelegate.isMainVaultWindow($0) } ?? false
        let mainWindowIsVisible = keyWindow?.isVisible ?? false
        let hasAttachedSheet = keyWindow?.attachedSheet != nil
        let appIsActive = NSApp.isActive
        #else
        let mainWindowIsKey = true
        let mainWindowIsVisible = true
        let hasAttachedSheet = false
        let appIsActive = true
        #endif
        guard VaultLockScreenPolicy.shouldAutoPromptTouchID(
            autoPromptEnabled: autoPromptTouchID,
            phaseIsLocked: model.phase == .locked,
            isOnlineSignIn: online,
            touchIDEnrolled: model.touchIDEnrolled,
            touchIDHardwareAvailable: model.touchIDHardwareAvailable,
            pending: model.pending,
            didAutoTrigger: didAutoTriggerTouchID,
            appIsActive: appIsActive,
            mainWindowIsKey: mainWindowIsKey,
            mainWindowIsVisible: mainWindowIsVisible,
            hasAttachedSheet: hasAttachedSheet
        ) else {
            return
        }
        didAutoTriggerTouchID = true
        model.unlockWithTouchID()
    }

    private var favoritesCount: Int {
        model.allWorkspaceItems.filter(\.favorite).count
    }

    private var archivedCount: Int {
        model.allWorkspaceInactiveItems.filter { $0.item.state == .archived }.count
    }

    private var allTrashTargets: [WorkspaceInactiveItem] {
        model.allWorkspaceInactiveItems.filter { $0.item.state == .trash }
    }

    private var permanentlyDeletableTrashTargets: [WorkspaceInactiveItem] {
        allTrashTargets.filter { model.supportsPermanentDelete(vaultID: $0.vaultID) }
    }

    private var trashCount: Int {
        allTrashTargets.count
    }

    private var displayedItems: [ItemSummary] {
        if filteredItems.isEmpty, sidebar == .all, search.isEmpty {
            let all = model.allWorkspaceItems
            if !all.isEmpty {
                return all
            }
        }
        return filteredItems
    }

    private var currentWorkspaceVaultScopeName: String? {
        switch model.workspaceScope {
        case .allVaults: return nil
        case .primary: return model.mountedVaults.isEmpty ? nil : model.primaryVaultDisplayName
        case .mounted(let id): return model.mountedVaults.first(where: { $0.id == id })?.name
        }
    }

    private func recomputeFilteredItems() {
        let all = model.allWorkspaceItems
        let scoped: [ItemSummary]
        var scopeFolder: String?
        var scopeKind: String?
        var scopeFavOnly = false
        let scopeVault = currentWorkspaceVaultScopeName

        switch sidebar {
        case .all:
            scoped = all
        case .favorites:
            scoped = all.filter(\.favorite)
            scopeFavOnly = true
        case .kind(let kind):
            scoped = all.filter { $0.kind == kind }
            scopeKind = OmniSearchRawItem.rustKind(for: kind)
        case .folder(let folderID):
            scoped = all.filter { $0.folderID == folderID }
            scopeFolder = model.vault?.folders.first(where: { $0.id == folderID })?.name
        case .collection(let collectionID):
            scoped = all.filter { $0.collectionIDs.contains(collectionID) }
        case .tag(let tagName):
            scoped = all.filter { item in
                item.tags.contains { $0.caseInsensitiveCompare(tagName) == .orderedSame }
            }
        case .vaultHealth, .archive, .trash, .settings:
            filteredItems = []
            omniResponse = .empty
            omniHitsByRef = [:]
            return
        }

        let trimmed = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let response = model.omniSearch(
            OmniSearchRequest(
                query: trimmed,
                context: OmniSearchContext(),
                scope: OmniSearchScope(
                    lifecycle: nil,
                    folder: scopeFolder,
                    vault: scopeVault,
                    kind: scopeKind,
                    favoritesOnly: scopeFavOnly
                ),
                limit: max(model.totalWorkspaceItemCount, 200)
            )
        )
        omniResponse = response
        var hitsMap = [WorkspaceItemRef: OmniSearchHit]()
        hitsMap.reserveCapacity(response.hits.count)
        for hit in response.hits {
            if let ref = hit.workspaceRef {
                hitsMap[ref] = hit
            }
        }
        omniHitsByRef = hitsMap

        let scopedByRef = Dictionary(scoped.map { ($0.workspaceKey, $0) }, uniquingKeysWith: { first, _ in first })
        if response.hits.isEmpty && trimmed.isEmpty && !scoped.isEmpty {
            filteredItems = scoped
        } else {
            filteredItems = response.hits.compactMap { hit in
                hit.workspaceRef.flatMap { scopedByRef[$0] }
            }
        }
        if model.workspaceSelections.count > 1 {
            let visibleKeys = Set(filteredItems.map(\.workspaceKey))
            let pruned = model.workspaceSelections.intersection(visibleKeys)
            if pruned != model.workspaceSelections {
                model.workspaceSelections = pruned
            }
        }
    }

    private func toggleSearchOperator(_ token: String) {
        let parts = search.split(whereSeparator: \.isWhitespace).map(String.init)
        if let idx = parts.firstIndex(where: { $0.caseInsensitiveCompare(token) == .orderedSame }) {
            var updated = parts
            updated.remove(at: idx)
            search = updated.joined(separator: " ")
        } else {
            let trimmed = search.trimmingCharacters(in: .whitespacesAndNewlines)
            search = trimmed.isEmpty ? token : "\(trimmed) \(token)"
        }
    }

    private func applyAutocomplete(_ suggestion: OmniSearchAutocompleteSuggestion) {
        let utf8 = Array(search.utf8)
        let start = min(max(0, suggestion.replaceByteStart), utf8.count)
        let end = min(max(start, suggestion.replaceByteEnd), utf8.count)
        let prefix = String(decoding: utf8[0..<start], as: UTF8.self)
        let suffix = String(decoding: utf8[end..<utf8.count], as: UTF8.self)
        let spacer = suggestion.insertText.hasSuffix(":") ? "" : " "
        search = "\(prefix)\(suggestion.insertText)\(spacer)\(suffix)"
    }

    private func stepSelection(by delta: Int) {
        let items = displayedItems
        guard !items.isEmpty else { return }
        if let current = model.selection,
           let idx = items.firstIndex(where: { $0.id == current && $0.vaultID == model.selectionVaultID })
                ?? items.firstIndex(where: { $0.id == current }) {
            let nextItem = items[min(max(idx + delta, 0), items.count - 1)]
            model.select(nextItem.id, vaultID: nextItem.vaultID, useExplicitVaultID: true)
        } else {
            let first = items[0]
            model.select(first.id, vaultID: first.vaultID, useExplicitVaultID: true)
        }
    }

    private var inactiveItems: [WorkspaceInactiveItem] {
        let state: ItemLifecycleState
        switch sidebar {
        case .archive: state = .archived
        case .trash: state = .trash
        default: return []
        }
        return MultiVaultWorkspace.filterInactiveItems(
            model.allWorkspaceInactiveItems,
            state: state,
            query: search,
            scopeVault: currentWorkspaceVaultScopeName,
            limit: model.totalWorkspaceItemCount,
            omniSearch: model.omniSearch
        )
    }

    private var selectedInactiveItem: WorkspaceInactiveItem? {
        guard let selectedInactive else { return nil }
        return inactiveItems.first(where: { $0.id == selectedInactive })
    }

    private var vaultPane: some View {
        vaultSplitView
            .onKeyPress(.downArrow, action: handleDownArrowKey)
            .onKeyPress(.upArrow, action: handleUpArrowKey)
            .onKeyPress(.escape, action: handleEscapeKey)
            .onAppear(perform: handleVaultAppear)
            .onChange(of: model.vaultGeneration) { handleVaultDataChanged() }
            .onChange(of: model.workspaceScope) { handleVaultDataChanged() }
            .onChange(of: model.searchRecencyGeneration) { handleVaultDataChanged() }
            .onChange(of: model.searchFocusRequest) { handleSearchFocusRequest() }
            .onChange(of: model.quickAccessOpenItemRequest?.token) { handleQuickAccessOpenRequest() }
            .onChange(of: search) { handleSearchChange() }
            .onChange(of: model.workspaceSelections) { _, newSelection in
                model.activity()
                handleWorkspaceSelectionChange(newSelection.count == 1 ? newSelection.first : nil)
            }
            .onChange(of: model.openSettingsRequest) { handleOpenSettingsRequest() }
            .onChange(of: model.openDataFoldersRequest) { handleOpenDataFoldersRequest() }
            .onChange(of: sidebarSelection) { _, newValue in handleSidebarSelectionChange(newValue) }
            .onChange(of: sidebar) { handleSidebarChange() }
            .toolbar { vaultToolbarContent }
    }

    private var vaultSplitView: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebarColumn
                .navigationSplitViewColumnWidth(
                    min: ClavigerMetrics.Columns.sidebarMin,
                    ideal: ClavigerMetrics.Columns.sidebarIdeal,
                    max: ClavigerMetrics.Columns.sidebarMax
                )
        } content: {
            listColumn
                .navigationSplitViewColumnWidth(
                    min: ClavigerMetrics.Columns.listMin,
                    ideal: ClavigerMetrics.Columns.listIdeal,
                    max: ClavigerMetrics.Columns.listMax
                )
        } detail: {
            inspectorColumn
                .navigationSplitViewColumnWidth(
                    min: ClavigerMetrics.Columns.inspectorMin,
                    ideal: ClavigerMetrics.Columns.inspectorIdeal
                )
        }
        .searchable(text: $search, isPresented: $searchPresented, placement: .toolbar, prompt: L10n("vault.search.placeholder_mac"))
        .overlay(alignment: .bottom) {
            if let toast = model.copyToast {
                VaultCopyToastView(message: toast)
                    .padding(.bottom, ClavigerMetrics.Spacing.xl)
                    .allowsHitTesting(false)
            }
        }
    }

    @ToolbarContentBuilder
    private var vaultToolbarContent: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button(L10n("item.action.new"), systemImage: "plus") {
                model.activity()
                model.newItemOpen = true
            }
            .labelStyle(.iconOnly)
            .help(L10n("item.action.new_shortcut"))
            .accessibilityLabel(L10n("item.action.new"))
            .disabled(model.pending || model.vault == nil || model.vault?.itemCreation == .unavailable)

            Button(L10n("vault.toolbar.sync"), systemImage: "arrow.clockwise", action: model.sync)
                .labelStyle(.iconOnly)
                .help(L10n("vault.toolbar.sync_shortcut"))
                .accessibilityLabel(L10n("app.menu.sync_vault"))
                .disabled(model.pending || model.syncing)

            Button(L10n("vault.toolbar.generator"), systemImage: "dice") {
                model.activity()
                model.generatorOpen = true
            }
            .labelStyle(.iconOnly)
            .help(L10n("vault.toolbar.generator_shortcut"))
            .accessibilityLabel(L10n("vault.toolbar.generator"))
            .accessibilityIdentifier("generator-button")

            Button(L10n("vault.toolbar.lock"), systemImage: "lock", action: model.lock)
                .labelStyle(.iconOnly)
                .help(L10n("vault.toolbar.lock_shortcut"))
                .accessibilityLabel(L10n("app.menu.lock_vault"))
        }
    }

    private var supportsItemArrowNavigation: Bool {
        sidebar != .settings && sidebar != .vaultHealth && sidebar != .archive && sidebar != .trash
    }

    private func handleDownArrowKey() -> KeyPress.Result {
        guard supportsItemArrowNavigation else { return .ignored }
        stepSelection(by: 1)
        return .handled
    }

    private func handleUpArrowKey() -> KeyPress.Result {
        guard supportsItemArrowNavigation else { return .ignored }
        stepSelection(by: -1)
        return .handled
    }

    private func handleEscapeKey() -> KeyPress.Result {
        if !search.isEmpty {
            search = ""
            return .handled
        }
        if model.workspaceSelections.count > 1 {
            model.select(nil)
            return .handled
        }
        return .ignored
    }

    private func handleVaultAppear() {
        #if CLAVIGER_FIXTURE_BUILD
        if model.fixtureRouteActive, model.fixtureActiveRoute == .settings {
            sidebar = .settings
            sidebarSelection = .settings
            return
        }
        #endif
        if filteredItems.isEmpty, !(model.vault?.items.isEmpty ?? true) {
            recomputeFilteredItems()
        }
    }

    private func handleVaultDataChanged() {
        Task { @MainActor in
            recomputeFilteredItems()
        }
    }

    private func handleSearchFocusRequest() {
        if model.phase == .open, !searchPresented {
            searchPresented = true
        }
    }

    private func handleQuickAccessOpenRequest() {
        guard let request = model.quickAccessOpenItemRequest else { return }
        if case .mounted = model.workspaceScope {
            model.setWorkspaceScope(.allVaults)
        }
        sidebar = .all
        sidebarSelection = .all
        search = ""
        Task { @MainActor in
            recomputeFilteredItems()
            model.select(request.itemID, vaultID: nil, useExplicitVaultID: true)
        }
    }

    private func handleSearchChange() {
        model.activity()
        var tx = Transaction()
        tx.disablesAnimations = true
        tx.animation = nil
        withTransaction(tx) {
            recomputeFilteredItems()
        }
    }

    private func handleWorkspaceSelectionChange(_ newRef: WorkspaceItemRef?) {
        if pendingLargeTypeRef != newRef {
            pendingLargeTypeRef = nil
        }
        Task { @MainActor in
            model.syncSelection(newRef?.itemID, vaultID: newRef?.vaultID, useExplicitVaultID: true)
        }
    }

    private func handleOpenSettingsRequest() {
        if model.phase == .open {
            sidebar = .settings
            sidebarSelection = .settings
        }
    }

    private func handleOpenDataFoldersRequest() {
        if model.phase == .open {
            settingsCategory = .dataFolders
            sidebar = .settings
            sidebarSelection = .settings
        }
    }

    private func handleSidebarSelectionChange(_ newValue: SidebarDestination?) {
        let resolved = newValue ?? .all
        guard resolved != sidebar else { return }
        Task { @MainActor in
            sidebar = resolved
        }
    }

    private func handleSidebarChange() {
        model.activity()
        Task { @MainActor in
            selectedInactive = nil
            recomputeFilteredItems()
            let hidesActiveSelection = sidebar == .archive || sidebar == .trash || sidebar == .settings
            if hidesActiveSelection {
                model.select(nil)
                return
            }
            guard sidebar != .vaultHealth, let selection = model.workspaceSelection else { return }
            let stillVisible = filteredItems.contains { $0.workspaceKey == selection }
            if !stillVisible {
                model.select(nil)
            }
        }
    }

    private var sidebarColumn: some View {
        VStack(spacing: ClavigerMetrics.Spacing.none) {
            List(selection: $sidebarSelection) {
                Section(L10n("nav.vaults")) {
                    Button {
                        model.setWorkspaceScope(.allVaults)
                        recomputeFilteredItems()
                    } label: {
                        HStack {
                            Label(L10n("nav.all_vaults"), systemImage: "square.stack.3d.up")
                            Spacer()
                            if model.workspaceScope == .allVaults {
                                Image(systemName: "checkmark")
                                    .font(.caption)
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .help(L10n("nav.all_vaults"))
                    .accessibilityIdentifier("SidebarAllVaultsButton")

                    Button {
                        model.setWorkspaceScope(.primary)
                        recomputeFilteredItems()
                    } label: {
                        HStack {
                            Label(model.primaryVaultDisplayName, systemImage: model.isLocalVault ? "lock.doc" : "server.rack")
                                .lineLimit(1)
                            Spacer()
                            if model.workspaceScope == .primary {
                                Image(systemName: "checkmark")
                                    .font(.caption)
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .help(model.primaryVaultDisplayName)

                    ForEach(model.mountedVaults) { mounted in
                        Button {
                            model.setWorkspaceScope(.mounted(mounted.id))
                            recomputeFilteredItems()
                        } label: {
                            HStack {
                                Label(mounted.name, systemImage: "lock.doc.fill")
                                    .lineLimit(1)
                                Spacer()
                                if model.workspaceScope == .mounted(mounted.id) {
                                    Image(systemName: "checkmark")
                                        .font(.caption)
                                        .foregroundStyle(Color.accentColor)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .help(mounted.name)
                        .badge(mounted.itemCount)
                        .contextMenu {
                            Button(L10n("nav.unmount_vault"), role: .destructive) {
                                model.unmountLocalVault(mounted.id)
                                recomputeFilteredItems()
                            }
                        }
                    }

                    Button {
                        model.mountVaultSheetOpen = true
                    } label: {
                        Label(L10n("nav.mount_local_vault"), systemImage: "plus.circle")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("SidebarMountLocalVaultButton")
                }

                Section(L10n("nav.library")) {
                    Label(L10n("nav.all_items"), systemImage: "tray.full")
                        .tag(SidebarDestination.all)
                    Label(L10n("nav.favorites"), systemImage: "star")
                        .badge(favoritesCount)
                        .tag(SidebarDestination.favorites)
                    Label(L10n("nav.logins"), systemImage: "key")
                        .tag(SidebarDestination.kind(.login))
                    Label(L10n("nav.notes"), systemImage: "note.text")
                        .tag(SidebarDestination.kind(.note))
                    Label(L10n("nav.cards"), systemImage: "creditcard")
                        .tag(SidebarDestination.kind(.card))
                    Label(L10n("nav.identities"), systemImage: "person.crop.rectangle")
                        .tag(SidebarDestination.kind(.identity))
                    Label(L10n("nav.ssh_keys"), systemImage: "terminal")
                        .tag(SidebarDestination.kind(.sshKey))
                }

                if let folders = model.vault?.folders, !folders.isEmpty {
                    Section(L10n("nav.folders")) {
                        ForEach(folders) { folder in
                            sidebarFolderRow(folder)
                        }
                    }
                }

                let workspaceTags = model.allWorkspaceTags
                if !workspaceTags.isEmpty {
                    Section(L10n("nav.tags")) {
                        ForEach(workspaceTags, id: \.tag) { entry in
                            Label(entry.tag, systemImage: "number")
                                .badge(entry.count)
                                .tag(SidebarDestination.tag(entry.tag))
                        }
                    }
                }

                if let collections = model.vault?.collections, !collections.isEmpty {
                    Section(L10n("nav.collections")) {
                        ForEach(collections) { collection in
                            Label(collection.name, systemImage: "rectangle.stack")
                                .tag(SidebarDestination.collection(collection.id))
                        }
                    }
                }

                Section(L10n("nav.vault")) {
                    Label(L10n("nav.vault_health"), systemImage: "checkmark.shield")
                        .badge(model.healthFindingsCount)
                        .tag(SidebarDestination.vaultHealth)
                    Label(L10n("nav.archive"), systemImage: "archivebox")
                        .badge(archivedCount)
                        .tag(SidebarDestination.archive)
                    Label(L10n("nav.trash"), systemImage: "trash")
                        .badge(trashCount)
                        .tag(SidebarDestination.trash)
                }

                Section {
                    Button {
                        sidebarSelection = .settings
                    } label: {
                        HStack {
                            Label(L10n("nav.settings"), systemImage: "gearshape")
                            Spacer()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("settings-button")
                    .tag(SidebarDestination.settings)
                }
            }
            .listStyle(.sidebar)
            .id(l10n.revision)

            if let vault = model.vault {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Button {
                            syncStatusPopover.toggle()
                        } label: {
                            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                                Image(systemName: vault.stale ? "clock.arrow.circlepath" : "checkmark.circle")
                                    .foregroundStyle(vault.stale ? Color.orange : Color.secondary)
                                    .accessibilityHidden(true)
                                Text(vault.stale ? L10n("vault.status.offline") : L10n("vault.status.synced"))
                                Text(vault.lastSync, format: .dateTime.month().day().hour().minute())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                        .help(vault.stale
                              ? (model.lastSyncError ?? L10n("vault.status.offline_hint"))
                              : L10n("vault.status.last_synced_fmt", ClavigerL10n.formatDate(vault.lastSync, dateStyle: .medium, timeStyle: .short)))
                        .popover(isPresented: $syncStatusPopover) {
                            syncStatusPopoverContent(for: vault)
                                .frame(width: ClavigerMetrics.Popover.syncStatusWidth,
                                       height: ClavigerMetrics.Popover.syncStatusHeight)
                        }
                        Spacer(minLength: ClavigerMetrics.Spacing.xs)
                        if vault.stale {
                            ClavigerIconButton(
                                title: L10n("vault.toolbar.sync_now"),
                                systemName: "arrow.clockwise",
                                helpText: L10n("vault.toolbar.sync_now_shortcut"),
                                action: model.sync
                            )
                            .disabled(model.pending || model.syncing)
                        }
                    }
                    .font(.caption)
                    if vault.unavailable > 0 {
                        Text(L10n("vault.status.unavailable_fmt", vault.unavailable))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.horizontal, ClavigerMetrics.Spacing.lg)
                .padding(.vertical, ClavigerMetrics.Spacing.sm)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func syncStatusPopoverContent(for vault: VaultPresentation) -> some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
            Label(vault.stale ? L10n("vault.status.offline_snapshot") : L10n("vault.status.connected_synced"),
                  systemImage: vault.stale ? "clock.arrow.circlepath" : "checkmark.circle.fill")
                .font(.headline)
                .foregroundStyle(vault.stale ? Color.orange : Color.green)
            if !model.server.isEmpty {
                Text(model.server)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Text(L10n("vault.status.last_sync_fmt", ClavigerL10n.formatDate(vault.lastSync, dateStyle: .medium, timeStyle: .short)))
                .font(.caption)
                .foregroundStyle(.secondary)
            if vault.stale {
                Text(model.lastSyncError ?? L10n("vault.status.offline_refresh_hint"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Button(L10n("vault.toolbar.sync_now"), systemImage: "arrow.clockwise") {
                    syncStatusPopover = false
                    model.sync()
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.pending || model.syncing)
                if model.isLocalVault && vault.stale {
                    Button(L10n("auth.local.choose_file"), systemImage: "folder") {
                        syncStatusPopover = false
                        model.pickAndReconnectLocalVault()
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.pending || model.syncing)
                }
            }
        }
        .padding(ClavigerMetrics.Spacing.md)
    }

    @ViewBuilder
    private var listColumn: some View {
        VStack(spacing: ClavigerMetrics.Spacing.none) {
            if let alert = model.alert {
                message(alert)
                    .padding(.horizontal, ClavigerMetrics.Inset.standard)
                    .padding(.vertical, ClavigerMetrics.Spacing.sm)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else if let status = model.status {
                Text(status)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, ClavigerMetrics.Inset.standard)
                    .padding(.vertical, ClavigerMetrics.Spacing.sm)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            listColumnContent
        }
    }

    @ViewBuilder
    private var listColumnContent: some View {
        if sidebar == .archive || sidebar == .trash {
            if inactiveItems.isEmpty {
                ContentUnavailableView(
                    sidebar == .archive ? L10n("item.archive.empty_state") : L10n("item.trash.empty_state"),
                    systemImage: sidebar == .archive ? "archivebox" : "trash"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                VStack(spacing: ClavigerMetrics.Spacing.none) {
                    if sidebar == .trash {
                        let emptyTargets = permanentlyDeletableTrashTargets
                        HStack {
                            Text(L10nPlural("trash.items_in_trash.count", count: inactiveItems.count))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            if !emptyTargets.isEmpty {
                                Button(L10n("item.trash.empty.ellipsis"), role: .destructive) {
                                    confirmEmptyTrash = true
                                }
                                .buttonStyle(.borderless)
                                .font(.caption)
                                .disabled(model.pending)
                            }
                        }
                        .padding(.horizontal, ClavigerMetrics.Spacing.md)
                        .padding(.vertical, ClavigerMetrics.Spacing.sm)
                    }
                    List(selection: $selectedInactive) {
                        ForEach(inactiveItems) { entry in
                            HStack(spacing: ClavigerMetrics.Spacing.md) {
                                ItemBadgeView(name: entry.item.name, host: nil, kind: entry.item.kind, size: ClavigerMetrics.Badge.row)
                                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                                    Text(entry.item.name).lineLimit(1)
                                    if !model.mountedVaults.isEmpty, let vaultName = entry.vaultName {
                                        Text("\(entry.item.kind.label) · \(vaultName)")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    } else {
                                        Text(entry.item.kind.label).font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                                Spacer(minLength: ClavigerMetrics.Spacing.xs)
                                if entry.item.reprompt {
                                    Image(systemName: "lock.shield")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, ClavigerMetrics.Row.itemPaddingV)
                            .frame(minHeight: ClavigerMetrics.Row.itemMinHeight)
                            .tag(entry.id)
                            .listRowSeparator(.hidden)
                            .listRowInsets(ClavigerMetrics.Row.listInsets)
                            .contextMenu {
                                inactiveContextMenu(for: entry)
                            }
                        }
                    }
                    .listStyle(.inset)
                }
            }
        } else if sidebar == .vaultHealth {
            VaultHealthView(model: model, embedded: true) { id in
                model.select(id, vaultID: nil, useExplicitVaultID: true)
            }
        } else if sidebar == .settings {
            SettingsCategoryList(selection: $settingsCategory)
        } else {
            VStack(spacing: ClavigerMetrics.Spacing.none) {
                if !search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || searchPresented {
                    omniSearchFilterBar
                }
                if model.workspaceSelections.count > 1 {
                    bulkSelectionCountStrip
                }
                List(selection: $model.workspaceSelections) {
                    ForEach(Array(displayedItems.enumerated()), id: \.element.workspaceKey) { index, item in
                        let hit = omniHitsByRef[item.workspaceKey]
                        let hasReason = !item.reprompt
                            && hit?.matchReason != nil
                            && hit?.matchReason?.field != "title"
                            && !(hit?.matchReason?.snippet.isEmpty ?? true)
                        ItemListRow(item: item, hit: hit)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .frame(height: hasReason ? ClavigerMetrics.Row.itemWithReasonMinHeight : ClavigerMetrics.Row.itemMinHeight)
                            .contentShape(Rectangle())
                            .accessibilityIdentifier(index == 0 ? "vault-first-item" : "vault-item-\(item.id.uuidString)")
                            .tag(item.workspaceKey)
                            .listRowSeparator(.hidden)
                            .listRowInsets(ClavigerMetrics.Row.listInsets)
                            .draggable(BulkItemDragRegistry.shared.register(dragRefs(for: item)))
                            .contextMenu {
                                itemContextMenu(for: item)
                            }
                    }
                }
                .listStyle(.inset)
                .transaction { tx in
                    tx.disablesAnimations = true
                    tx.animation = nil
                }
                .accessibilityIdentifier("vault-items")
                .overlay {
                    if displayedItems.isEmpty {
                        if model.vault?.items.isEmpty == true && sidebar == .all && search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            ContentUnavailableView {
                                Label(L10n("vault.empty.no_items"), systemImage: "lock.square.stack")
                            } description: {
                                Text(L10n("import.subtitle.supported"))
                                    .multilineTextAlignment(.center)
                            } actions: {
                                VStack(spacing: ClavigerMetrics.Spacing.sm) {
                                    Button {
                                        model.importWizardOpen = true
                                    } label: {
                                        Label(L10n("import.title"), systemImage: "square.and.arrow.down")
                                            .frame(maxWidth: .infinity)
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .accessibilityIdentifier("EmptyVaultImportButton")

                                    Button {
                                        model.newItemOpen = true
                                    } label: {
                                        Label(L10n("item.action.new"), systemImage: "plus")
                                            .frame(maxWidth: .infinity)
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(model.pending || model.vault == nil || model.vault?.itemCreation == .unavailable)
                                    .accessibilityIdentifier("EmptyVaultNewItemButton")
                                }
                                .frame(maxWidth: ClavigerMetrics.Sheet.emptyVaultActionMaxWidth)
                            }
                            .padding(.horizontal, ClavigerMetrics.Spacing.lg)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                        } else if search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            ContentUnavailableView(L10n("vault.empty.no_items"), systemImage: "lock.square.stack")
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        } else {
                            ContentUnavailableView {
                                Label(L10n("vault.empty.no_results"), systemImage: "magnifyingglass")
                            } description: {
                                VStack(spacing: ClavigerMetrics.Spacing.xs) {
                                    Text(L10n("vault.empty.no_match_fmt", search.trimmingCharacters(in: .whitespacesAndNewlines)))
                                    if let suggestion = omniResponse.didYouMean {
                                        Button(L10n("vault.empty.did_you_mean_fmt", suggestion)) {
                                            search = suggestion
                                        }
                                        .buttonStyle(.link)
                                    }
                                }
                            } actions: {
                                Button(L10n("vault.empty.clear_filters")) {
                                    search = ""
                                    sidebar = .all
                                    sidebarSelection = .all
                                }
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                        }
                    }
                }
                if !search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    crossScopeRecoveryFooter
                }
            }
        }
    }

    @ViewBuilder
    private var omniSearchFilterBar: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: ClavigerMetrics.Spacing.xs) {
                    ForEach(["type:login", "has:totp", "is:fav", "is:weak"], id: \.self) { op in
                        let active = search.localizedCaseInsensitiveContains(op)
                        Button {
                            toggleSearchOperator(op)
                        } label: {
                            HStack(spacing: ClavigerMetrics.Spacing.xxs) {
                                Text(op)
                                if active {
                                    Image(systemName: "xmark")
                                }
                            }
                            .font(active ? ClavigerMetrics.Typography.captionCompactMedium : ClavigerMetrics.Typography.captionCompactFont)
                            .foregroundStyle(active ? .primary : .secondary)
                            .padding(.horizontal, ClavigerMetrics.Spacing.sm)
                            .padding(.vertical, ClavigerMetrics.Spacing.xxs)
                            .background(
                                Capsule(style: .continuous)
                                    .fill(active ? Color.accentColor.opacity(ClavigerMetrics.Opacity.badgeTint) : Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, ClavigerMetrics.Spacing.md)
                .padding(.vertical, ClavigerMetrics.Spacing.xs)
            }
            if !omniResponse.autocomplete.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        ForEach(omniResponse.autocomplete.prefix(5)) { suggestion in
                            Button {
                                applyAutocomplete(suggestion)
                            } label: {
                                Text(suggestion.label)
                                    .font(ClavigerMetrics.Typography.captionCompactMedium)
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, ClavigerMetrics.Spacing.sm)
                                    .padding(.vertical, ClavigerMetrics.Spacing.xxs)
                                    .background(
                                        RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.subtle, style: .continuous)
                                            .fill(Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, ClavigerMetrics.Spacing.md)
                    .padding(.bottom, ClavigerMetrics.Spacing.xs)
                }
            }
        }
    }

    @ViewBuilder
    private var crossScopeRecoveryFooter: some View {
        let buckets = omniResponse.buckets
        let allowAllItemsRecovery = !ItemSummary.explicitLifecycleTargetsInactive(in: search)
        let extraAll = allowAllItemsRecovery && (sidebar != .all || model.workspaceScope != .allVaults)
            ? max(0, buckets.allVaultCount - displayedItems.count)
            : 0
        if extraAll > 0 || buckets.archiveCount > 0 || buckets.trashCount > 0 {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    crossScopeRecoveryButtons(
                        allVaultCount: buckets.allVaultCount,
                        archiveCount: buckets.archiveCount,
                        trashCount: buckets.trashCount,
                        extraAll: extraAll
                    )
                    Spacer(minLength: ClavigerMetrics.Spacing.none)
                }
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                    crossScopeRecoveryButtons(
                        allVaultCount: buckets.allVaultCount,
                        archiveCount: buckets.archiveCount,
                        trashCount: buckets.trashCount,
                        extraAll: extraAll
                    )
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(ClavigerMetrics.Typography.captionCompactFont)
            .padding(.horizontal, ClavigerMetrics.Spacing.md)
            .padding(.vertical, ClavigerMetrics.Spacing.xs)
        }
    }

    private func recoverToCrossScope(_ target: SidebarDestination) {
        let strippedSearch = ItemSummary.strippingLifecycleOperators(from: search)
        if strippedSearch != search {
            search = strippedSearch
        }
        if model.workspaceScope != .allVaults {
            model.setWorkspaceScope(.allVaults)
        }
        let changedSidebar = sidebar != target || sidebarSelection != target
        sidebar = target
        sidebarSelection = target
        if target == .all && !changedSidebar {
            recomputeFilteredItems()
        }
    }

    @ViewBuilder
    private func crossScopeRecoveryButtons(
        allVaultCount: Int,
        archiveCount: Int,
        trashCount: Int,
        extraAll: Int
    ) -> some View {
        if extraAll > 0 {
            Button(L10n("nav.all_items_count", allVaultCount)) {
                recoverToCrossScope(.all)
            }
            .buttonStyle(.link)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
        }
        if archiveCount > 0 {
            Button(L10n("nav.archive_count", archiveCount)) {
                recoverToCrossScope(.archive)
            }
            .buttonStyle(.link)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
        }
        if trashCount > 0 {
            Button(L10n("nav.trash_count", trashCount)) {
                recoverToCrossScope(.trash)
            }
            .buttonStyle(.link)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
        }
    }

    @ViewBuilder
    private func inactiveContextMenu(for entry: WorkspaceInactiveItem) -> some View {
        if entry.item.state == .archived {
            Button(L10n("item.action.restore_to_vault_ellipsis"), systemImage: "arrow.uturn.backward") {
                lifecycleTarget = LifecycleTarget(id: entry.item.id, vaultID: entry.vaultID, action: .unarchive)
            }
            .disabled(model.pending)
            Button(L10n("item.action.move_to_trash_ellipsis"), systemImage: "trash", role: .destructive) {
                lifecycleTarget = LifecycleTarget(id: entry.item.id, vaultID: entry.vaultID, action: .trash)
            }
            .disabled(model.pending)
        } else if entry.item.state == .trash {
            Button(L10n("common.restore.ellipsis"), systemImage: "arrow.uturn.backward") {
                lifecycleTarget = LifecycleTarget(id: entry.item.id, vaultID: entry.vaultID, action: .restore)
            }
            .disabled(model.pending)
            if model.supportsPermanentDelete(vaultID: entry.vaultID) {
                Button(L10n("item.action.delete_permanently_ellipsis"), systemImage: "trash.slash", role: .destructive) {
                    permanentDeleteTarget = entry
                }
                .disabled(model.pending)
            }
        }
    }

    private var selectedWorkspaceItems: [ItemSummary] {
        guard !model.workspaceSelections.isEmpty else { return [] }
        let selected = model.workspaceSelections
        return displayedItems.filter { selected.contains($0.workspaceKey) }
    }

    private func dragRefs(for item: ItemSummary) -> [WorkspaceItemRef] {
        if model.workspaceSelections.contains(item.workspaceKey), model.workspaceSelections.count > 1 {
            return selectedWorkspaceItems.map(\.workspaceKey)
        }
        return [item.workspaceKey]
    }

    private func contextMenuTargets(for item: ItemSummary) -> [ItemSummary] {
        if model.workspaceSelections.contains(item.workspaceKey), model.workspaceSelections.count > 1 {
            return selectedWorkspaceItems
        }
        return [item]
    }

    private func bulkEvaluation(for items: [ItemSummary]) -> BulkMoveSelectionPolicy.Evaluation {
        let distinctVaults = Set(items.map(\.vaultID))
        let targetVaultID: UUID? = distinctVaults.count == 1 ? distinctVaults.first ?? nil : nil
        return BulkMoveSelectionPolicy.evaluate(
            selectedItems: items,
            availableFolders: model.folders(forVaultID: targetVaultID),
            isVaultStale: model.isVaultStale(vaultID: targetVaultID)
        )
    }

    private func sidebarFolderRow(_ folder: VaultFolder) -> some View {
        let isDropTarget = dropTargetedFolderID == folder.id
        return Label(folder.name, systemImage: "folder")
            .padding(.vertical, ClavigerMetrics.Spacing.xxs)
            .padding(.horizontal, ClavigerMetrics.Spacing.xs)
            .listRowBackground(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.subtle, style: .continuous)
                    .fill(isDropTarget ? Color.accentColor.opacity(ClavigerMetrics.Opacity.badgeTint) : Color.clear)
                    .overlay(
                        RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.subtle, style: .continuous)
                            .stroke(isDropTarget ? Color.accentColor : Color.clear, lineWidth: ClavigerMetrics.Stroke.hairline)
                    )
            )
            .tag(SidebarDestination.folder(folder.id))
            .dropDestination(for: String.self) { tokens, _ in
                handleFolderDrop(tokens: tokens, folderID: folder.id)
            } isTargeted: { targeted in
                if targeted {
                    dropTargetedFolderID = folder.id
                } else if dropTargetedFolderID == folder.id {
                    dropTargetedFolderID = nil
                }
            }
    }

    private func handleFolderDrop(tokens: [String], folderID: UUID) -> Bool {
        var refs: [WorkspaceItemRef] = []
        var seen = Set<WorkspaceItemRef>()
        for token in tokens {
            guard let resolved = BulkItemDragRegistry.shared.consume(token) else { continue }
            for ref in resolved where seen.insert(ref).inserted {
                refs.append(ref)
            }
        }
        guard !refs.isEmpty else { return false }
        let byRef = Dictionary(model.allWorkspaceItems.map { ($0.workspaceKey, $0) }, uniquingKeysWith: { first, _ in first })
        let items = refs.compactMap { byRef[$0] }
        let eval = BulkMoveSelectionPolicy.evaluateForPrimaryDrop(
            selectedItems: items,
            primaryFolders: model.vault?.folders ?? [],
            isPrimaryStale: model.vault?.stale ?? true
        )
        if eval.isCrossVault {
            model.alert = L10n("bulk.cross_vault_blocked")
            return false
        }
        guard eval.canMoveToFolder else { return false }
        requestBulkMove(items: items, to: folderID)
        return true
    }

    private func requestBulkMove(items: [ItemSummary], to folderID: UUID?) {
        let eval = bulkEvaluation(for: items)
        if eval.isCrossVault {
            model.alert = L10n("bulk.cross_vault_blocked")
            return
        }
        let willMove = eval.movableItems.filter { $0.folderID != folderID }
        guard !willMove.isEmpty, !model.isVaultStale(vaultID: eval.targetVaultID) else {
            if !items.isEmpty && !model.isVaultStale(vaultID: eval.targetVaultID) {
                model.performBulkMove(refs: items.map(\.workspaceKey), to: folderID)
            }
            return
        }
        let allRefs = items.map(\.workspaceKey)
        if willMove.contains(where: \.reprompt) {
            bulkRepromptPassword = ""
            bulkRepromptError = nil
            bulkRepromptSubmitting = false
            bulkRepromptTarget = BulkRepromptTarget(
                refs: allRefs,
                folderID: folderID,
                count: willMove.count
            )
            return
        }
        model.performBulkMove(refs: allRefs, to: folderID)
    }

    private var bulkSelectionCountStrip: some View {
        let items = selectedWorkspaceItems
        let eval = bulkEvaluation(for: items)
        return VStack(spacing: ClavigerMetrics.Spacing.none) {
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    Text(L10n("bulk.selected_count_fmt", items.count))
                        .font(.caption.weight(.semibold))
                        .monospacedDigit()
                    Spacer(minLength: ClavigerMetrics.Spacing.xs)
                    if items.count < displayedItems.count {
                        Button(L10n("bulk.select_all")) {
                            model.workspaceSelections = Set(displayedItems.map(\.workspaceKey))
                        }
                        .buttonStyle(.borderless)
                        .font(.caption)
                    }
                    Button(L10n("bulk.clear_selection")) {
                        model.select(nil)
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                }
                if eval.isCrossVault {
                    Text(L10n("bulk.cross_vault_blocked"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, ClavigerMetrics.Spacing.md)
            .padding(.vertical, ClavigerMetrics.Spacing.sm)
            .background(Color(nsColor: .controlBackgroundColor))
        }
    }

    @ViewBuilder
    private func bulkFolderChoices(
        for items: [ItemSummary],
        eval: BulkMoveSelectionPolicy.Evaluation,
        folders: [VaultFolder]
    ) -> some View {
        if eval.isCrossVault {
            Text(L10n("bulk.cross_vault_blocked"))
        } else if folders.isEmpty {
            Text(L10n("bulk.no_folders"))
        } else {
            ForEach(folders) { folder in
                Button(folder.name, systemImage: "folder") {
                    requestBulkMove(items: items, to: folder.id)
                }
            }
        }
    }

    @ViewBuilder
    private func bulkFolderMenuContent(for targets: [ItemSummary]) -> some View {
        let eval = bulkEvaluation(for: targets)
        let folders = eval.targetVaultID.map { model.folders(forVaultID: $0) } ?? (model.vault?.folders ?? [])
        let isStale = model.isVaultStale(vaultID: eval.targetVaultID)
        Menu {
            bulkFolderChoices(for: targets, eval: eval, folders: folders)
        } label: {
            Label(L10n("bulk.move_to_folder"), systemImage: "folder")
        }
        .disabled(model.pending || eval.isCrossVault || eval.movableItems.isEmpty || isStale || folders.isEmpty)

        if eval.hasItemsInFolder {
            Button(L10n("bulk.remove_from_folder"), systemImage: "folder.badge.minus") {
                requestBulkMove(items: targets, to: nil)
            }
            .disabled(model.pending || eval.isCrossVault || isStale)
        }
    }

    @ViewBuilder
    private func itemContextMenu(for item: ItemSummary) -> some View {
        let targets = contextMenuTargets(for: item)
        if targets.count > 1 {
            Text(L10n("bulk.selected_count_fmt", targets.count))
            Divider()
            bulkFolderMenuContent(for: targets)
            Divider()
            Button(L10n("bulk.clear_selection"), systemImage: "xmark.circle") {
                model.select(nil)
            }
        } else {
            if item.kind == .login {
                Button(L10n("app.menu.copy_username"), systemImage: "person") {
                    selectAndRequest(.copy(field: "username"), item: item)
                }
                Button(L10n("app.menu.copy_password"), systemImage: "key") {
                    selectAndRequest(.copy(field: "password"), item: item)
                }
                Button(L10n("app.menu.show_large_type"), systemImage: "textformat.size") {
                    if model.selection != item.id || model.selectionVaultID != item.vaultID {
                        model.select(item.id, vaultID: item.vaultID, useExplicitVaultID: true)
                    }
                    model.largeTypeItemTarget = item.workspaceKey
                }
                if item.hasTOTP {
                    Button(L10n("app.menu.copy_otp"), systemImage: "clock") {
                        selectAndRequest(.copyTOTP, item: item)
                    }
                }
                Divider()
            }
            bulkFolderMenuContent(for: targets)
            Divider()
            Button(L10n("common.edit.ellipsis"), systemImage: "pencil") {
                model.select(item.id, vaultID: item.vaultID, useExplicitVaultID: true)
                editItemTarget = EditItemTarget(id: item.id, vaultID: item.vaultID)
            }
            .disabled(model.pending)
            Button(L10n("common.archive.ellipsis"), systemImage: "archivebox") {
                model.select(item.id, vaultID: item.vaultID, useExplicitVaultID: true)
                lifecycleTarget = LifecycleTarget(id: item.id, vaultID: item.vaultID, action: .archive)
            }
            .disabled(model.pending)
            Button(L10n("item.action.move_to_trash_ellipsis"), systemImage: "trash", role: .destructive) {
                model.select(item.id, vaultID: item.vaultID, useExplicitVaultID: true)
                lifecycleTarget = LifecycleTarget(id: item.id, vaultID: item.vaultID, action: .trash)
            }
            .disabled(model.pending)
        }
    }

    private func selectAndRequest(_ operation: ItemOperation, item: ItemSummary) {
        if model.selection != item.id || model.selectionVaultID != item.vaultID {
            model.select(item.id, vaultID: item.vaultID, useExplicitVaultID: true)
        }
        model.request(operation, item: item.id, vaultID: item.vaultID, useExplicitVaultID: true)
    }

    @ViewBuilder
    private var inspectorColumn: some View {
        if sidebar == .settings {
            SettingsDetailView(category: settingsCategory, model: model)
        } else if let inactiveEntry = selectedInactiveItem {
            InactiveItemInspectorView(
                item: inactiveEntry.item,
                pending: model.pending,
                allowsPermanentDelete: model.supportsPermanentDelete(vaultID: inactiveEntry.vaultID),
                perform: { action in
                    lifecycleTarget = LifecycleTarget(id: inactiveEntry.item.id, vaultID: inactiveEntry.vaultID, action: action)
                },
                onPermanentDelete: {
                    permanentDeleteTarget = inactiveEntry
                }
            )
        } else if let detail = model.detail {
            ItemInspectorView(
                detail: detail,
                model: model,
                onTagSelected: { tag in
                    sidebar = .all
                    sidebarSelection = .all
                    search = "#\(tag)"
                },
                onLifecycle: { action in
                    lifecycleTarget = LifecycleTarget(id: detail.summary.id, vaultID: model.detailVaultID, action: action)
                }
            )
            .id(detail.summary.workspaceKey)
        } else if model.workspaceSelections.count > 1 {
            bulkSelectionInspector(items: selectedWorkspaceItems)
        } else {
            ContentUnavailableView(L10n("item.select_prompt"), systemImage: "lock.square.stack")
        }
    }

    private func bulkSelectionInspector(items: [ItemSummary]) -> some View {
        let eval = bulkEvaluation(for: items)
        let folders = eval.targetVaultID.map { model.folders(forVaultID: $0) } ?? (model.vault?.folders ?? [])
        let isStale = model.isVaultStale(vaultID: eval.targetVaultID)
        return VStack(spacing: ClavigerMetrics.Spacing.lg) {
            Image(systemName: "checklist")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            Text(L10n("bulk.selected_count_fmt", items.count))
                .font(.title2.weight(.semibold))
                .monospacedDigit()
            if eval.isCrossVault {
                Text(L10n("bulk.cross_vault_blocked"))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: ClavigerMetrics.Sheet.compactMinWidth)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    bulkInspectorActionButtons(items: items, eval: eval, folders: folders, isStale: isStale)
                }
                VStack(spacing: ClavigerMetrics.Spacing.sm) {
                    bulkInspectorActionButtons(items: items, eval: eval, folders: folders, isStale: isStale)
                }
            }
        }
        .padding(ClavigerMetrics.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private func bulkInspectorActionButtons(
        items: [ItemSummary],
        eval: BulkMoveSelectionPolicy.Evaluation,
        folders: [VaultFolder],
        isStale: Bool
    ) -> some View {
        Menu {
            bulkFolderChoices(for: items, eval: eval, folders: folders)
        } label: {
            Label(L10n("bulk.move_to_folder"), systemImage: "folder")
                .fixedSize(horizontal: true, vertical: false)
        }
        .fixedSize(horizontal: true, vertical: false)
        .disabled(model.pending || eval.isCrossVault || eval.movableItems.isEmpty || isStale || folders.isEmpty)
        .accessibilityIdentifier("BulkMoveToFolderMenu")

        if eval.hasItemsInFolder {
            Button(L10n("bulk.remove_from_folder")) {
                requestBulkMove(items: items, to: nil)
            }
            .buttonStyle(.bordered)
            .fixedSize(horizontal: true, vertical: false)
            .disabled(model.pending || eval.isCrossVault || isStale)
            .accessibilityIdentifier("BulkRemoveFromFolderButton")
        }

        Button(L10n("bulk.clear_selection")) {
            model.select(nil)
        }
        .buttonStyle(.bordered)
        .fixedSize(horizontal: true, vertical: false)
    }

    private func message(_ text: String) -> some View {
        Label(text, systemImage: "exclamationmark.circle")
            .font(.callout)
            .foregroundStyle(.red)
            .accessibilityIdentifier("vault-error")
    }

    private func chooseLocalVaultToCreate() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = []
        panel.allowsOtherFileTypes = true
        panel.nameFieldStringValue = "vault-backup.dat"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            selectedLocalURL = url
            localCreating = true
            passwordFocused = true
        }
    }

    private func chooseLocalVaultToOpen() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = []
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            selectedLocalURL = url
            localCreating = false
            passwordFocused = true
        }
    }

    private func chooseKeyfileToOpen() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "clavigerkey") ?? .data, .data]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            selectedKeyfileURL = url
        }
    }

    private func chooseKeyfileToGenerate() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "clavigerkey") ?? .data]
        panel.nameFieldStringValue = "Personal.clavigerkey"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            do {
                _ = try LocalVaultEnvelope.generateKeyfile(at: url)
                selectedKeyfileURL = url
            } catch {
                model.alert = L10n("auth.local.generate_keyfile_failed")
            }
        }
    }

    private func submit(online: Bool) {
        #if CLAVIGER_FIXTURE_BUILD
        if model.fixtureRouteActive {
            model.completeFixtureUnlock()
            return
        }
        #endif
        guard !model.pending else { return }
        if VaultLockScreenPolicy.shouldInvokeTouchIDOnEmptyPasswordSubmit(
            passwordIsEmpty: password.isEmpty,
            phaseIsLocked: model.phase == .locked,
            isOnlineSignIn: online,
            touchIDEnrolled: model.touchIDEnrolled,
            touchIDHardwareAvailable: model.touchIDHardwareAvailable,
            pending: model.pending
        ) {
            model.unlockWithTouchID()
            return
        }
        guard !password.isEmpty else { return }
        if online && model.phase == .signedOut && localMode {
            guard let url = selectedLocalURL else { return }
            if localCreating {
                guard password == confirmPassword else { return }
                model.createLocalVault(at: url, password: password, keyfileURL: selectedKeyfileURL)
            } else {
                model.openLocalVault(at: url, password: password, keyfileURL: selectedKeyfileURL)
            }
        } else if online {
            model.signIn(password, code: authenticator)
        } else {
            model.unlock(password, keyfileURL: selectedKeyfileURL)
        }
    }
}

private struct InactiveItemInspectorView: View {
    let item: InactiveVaultItem
    let pending: Bool
    let allowsPermanentDelete: Bool
    let perform: (ItemLifecycleAction) -> Void
    let onPermanentDelete: () -> Void

    var body: some View {
        Form {
            Section {
                HStack(spacing: ClavigerMetrics.Spacing.lg) {
                    ItemBadgeView(name: item.name, host: nil, kind: item.kind, size: ClavigerMetrics.Badge.inspector)
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                        Text(item.name)
                            .font(.title2.bold())
                            .textSelection(.enabled)
                        Label(item.kind.label, systemImage: item.kind.symbol)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.vertical, ClavigerMetrics.Spacing.xs)
            }
            Section(L10n("common.status")) {
                LabeledContent(L10n("common.location"), value: item.state == .archived ? L10n("nav.archive") : L10n("nav.trash"))
            }
            Section(L10n("common.actions")) {
                if item.state == .archived {
                    Button(L10n("item.action.restore_to_vault_ellipsis"), systemImage: "arrow.uturn.backward") {
                        perform(.unarchive)
                    }
                    .disabled(pending)
                    Button(L10n("item.action.move_to_trash_ellipsis"), systemImage: "trash", role: .destructive) {
                        perform(.trash)
                    }
                    .disabled(pending)
                } else if item.state == .trash {
                    Button(L10n("common.restore.ellipsis"), systemImage: "arrow.uturn.backward") {
                        perform(.restore)
                    }
                    .disabled(pending)
                    if allowsPermanentDelete {
                        Button(L10n("item.action.delete_permanently_ellipsis"), systemImage: "trash.slash", role: .destructive) {
                            onPermanentDelete()
                        }
                        .disabled(pending)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }
}

private struct ItemListRow: View {
    let item: ItemSummary
    var hit: OmniSearchHit? = nil

    private var secondaryLine: String {
        if item.reprompt {
            return item.kind.label
        }
        return item.subtitle ?? item.host ?? item.kind.label
    }

    var body: some View {
        HStack(spacing: ClavigerMetrics.Spacing.md) {
            ItemBadgeView(name: item.name, host: item.host, kind: item.kind, size: ClavigerMetrics.Badge.row)
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                Text(OmniSearchHighlighter.attributedString(item.name, ranges: hit?.titleRanges ?? []))
                    .font(.body)
                    .lineLimit(1)
                Text(OmniSearchHighlighter.attributedString(secondaryLine, ranges: item.reprompt ? [] : (hit?.subtitleRanges ?? [])))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if !item.reprompt,
                   let reason = hit?.matchReason,
                   reason.field != "title",
                   !reason.snippet.isEmpty {
                    Text(reason.snippet)
                        .font(ClavigerMetrics.Typography.captionCompactFont)
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: ClavigerMetrics.Spacing.xs)
            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                if item.favorite {
                    Image(systemName: "star.fill")
                        .font(.caption2)
                        .foregroundStyle(.yellow)
                        .accessibilityLabel(L10n("item.badge.favorite"))
                }
                if item.reprompt {
                    Image(systemName: "lock.shield")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel(L10n("item.badge.protected"))
                }
            }
        }
    }
}

private struct InspectorSectionCard<Content: View>: View {
    let title: String?
    @ViewBuilder let content: () -> Content

    init(title: String? = nil, @ViewBuilder content: @escaping () -> Content) {
        self.title = title
        self.content = content
    }

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
            if let title {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.leading, ClavigerMetrics.Spacing.xs)
            }
            HStack(spacing: ClavigerMetrics.Spacing.none) {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                    content()
                }
                Spacer(minLength: ClavigerMetrics.Spacing.none)
            }
            .background(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.card, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.card, style: .continuous)
                    .strokeBorder(
                        Color(nsColor: .separatorColor).opacity(ClavigerMetrics.Opacity.cardBorder),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
            )
        }
    }
}

private struct ScopedInspectorRow: Identifiable {
    let id: String
    let row: InspectorDetailRow
    let isLast: Bool
}

private struct ScopedPasswordHistoryEntry: Identifiable {
    let id: String
    let entry: PasswordHistoryEntry
}

private struct ItemInspectorView: View {
    let detail: ItemDetail
    let model: VaultModel
    let onTagSelected: (String) -> Void
    let onLifecycle: (ItemLifecycleAction) -> Void

    private var scopedDetailRows: [ScopedInspectorRow] {
        let itemPrefix = detail.summary.id.uuidString
        let ordered = InspectorDetailLayout.orderedRows(for: detail)
        let lastIndex = ordered.count - 1
        return ordered.enumerated().map { index, row in
            ScopedInspectorRow(
                id: "\(itemPrefix)-\(row.id)",
                row: row,
                isLast: index == lastIndex
            )
        }
    }

    private var scopedPasswordHistory: [ScopedPasswordHistoryEntry] {
        let itemPrefix = detail.summary.id.uuidString
        return detail.passwordHistory.map { entry in
            ScopedPasswordHistoryEntry(
                id: "\(itemPrefix)-history-\(entry.id)",
                entry: entry
            )
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.none) {
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                HStack(spacing: ClavigerMetrics.Spacing.lg) {
                    ItemBadgeView(name: detail.summary.name, host: detail.summary.host, kind: detail.summary.kind, size: ClavigerMetrics.Badge.inspector)
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                        HStack(spacing: ClavigerMetrics.Spacing.sm) {
                            Text(detail.summary.name)
                                .font(.title2.bold())
                                .lineLimit(ClavigerMetrics.Row.inspectorTitleLineLimit)
                                .textSelection(.enabled)
                            if detail.summary.favorite {
                                Image(systemName: "star.fill")
                                    .font(.caption)
                                    .foregroundStyle(.yellow)
                            }
                        }
                        Label(detail.summary.kind.label, systemImage: detail.summary.kind.symbol)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        if !detail.summary.tags.isEmpty {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: ClavigerMetrics.Spacing.xs) {
                                    ForEach(detail.summary.tags, id: \.self) { tag in
                                        Button("#\(tag)") {
                                            onTagSelected(tag)
                                        }
                                        .buttonStyle(.plain)
                                        .font(ClavigerMetrics.Typography.captionCompactMedium)
                                        .foregroundStyle(Color.accentColor)
                                        .padding(.horizontal, ClavigerMetrics.Spacing.sm)
                                        .padding(.vertical, ClavigerMetrics.Spacing.xxs)
                                        .background(
                                            Capsule()
                                                .fill(Color.accentColor.opacity(ClavigerMetrics.Opacity.badgeTint))
                                        )
                                        .help(L10n("item.action.filter_by_tag_fmt", tag))
                                        .accessibilityIdentifier("InspectorTagPill-\(tag)")
                                    }
                                }
                            }
                        }
                    }
                    Spacer()
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        ClavigerIconButton(
                            title: L10n("item.action.edit"),
                            systemName: "pencil",
                            spec: ClavigerMetrics.Icon.headerAction,
                            helpText: L10n("item.action.edit_shortcut"),
                            accessibilityID: "edit-item"
                        ) {
                            model.activity()
                            model.editItemTarget = detail.summary.workspaceKey
                        }
                        .disabled(model.pending)

                        ClavigerIconButton(
                            title: L10n("item.action.archive"),
                            systemName: "archivebox",
                            spec: ClavigerMetrics.Icon.headerAction,
                            helpText: L10n("item.action.archive_shortcut"),
                            accessibilityID: "archive-item"
                        ) {
                            onLifecycle(.archive)
                        }
                        .disabled(model.pending)

                        ClavigerIconButton(
                            title: L10n("item.action.move_to_trash"),
                            systemName: "trash",
                            spec: ClavigerMetrics.Icon.headerAction,
                            helpText: L10n("item.action.move_to_trash"),
                            accessibilityID: "trash-item"
                        ) {
                            onLifecycle(.trash)
                        }
                        .disabled(model.pending)
                    }
                }
                if detail.summary.reprompt {
                    Label(L10n("item.reprompt.banner"), systemImage: "lock.shield")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, ClavigerMetrics.Spacing.xl)
            .padding(.top, ClavigerMetrics.Spacing.lg)
            .padding(.bottom, ClavigerMetrics.Spacing.md)

            ScrollView {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
                    if !scopedDetailRows.isEmpty {
                        InspectorSectionCard(title: L10n("item.section.details")) {
                            ForEach(scopedDetailRows) { entry in
                                switch entry.row {
                                case .field(let field):
                                    InspectorFieldRow(
                                        field: field,
                                        itemID: detail.summary.id,
                                        vaultID: detail.summary.vaultID,
                                        reprompt: detail.summary.reprompt,
                                        model: model
                                    )
                                case .totp:
                                    TOTPRow(
                                        itemID: detail.summary.id,
                                        vaultID: detail.summary.vaultID,
                                        reprompt: detail.summary.reprompt,
                                        model: model
                                    )
                                }
                            }
                        }
                    }

                    if !detail.passkeys.isEmpty {
                        InspectorSectionCard(title: L10n("item.section.passkeys")) {
                            ForEach(Array(detail.passkeys.enumerated()), id: \.element.id) { _, passkey in
                                InspectorPasskeyRow(passkey: passkey)
                                    .padding(.horizontal, ClavigerMetrics.Row.inspectorPaddingH)
                                    .padding(.vertical, ClavigerMetrics.Row.inspectorPaddingV)
                            }
                        }
                    }

                    InspectorSectionCard(title: L10n("item.section.attachments")) {
                        AttachmentDownloads(detail: detail, model: model)
                            .padding(.horizontal, ClavigerMetrics.Row.inspectorPaddingH)
                            .padding(.vertical, ClavigerMetrics.Row.inspectorPaddingV)
                    }

                    if !scopedPasswordHistory.isEmpty {
                        InspectorSectionCard {
                            DisclosureGroup(L10n("item.section.password_history_fmt", detail.passwordHistory.count)) {
                                VStack(spacing: ClavigerMetrics.Spacing.sm) {
                                    ForEach(scopedPasswordHistory) { item in
                                        PasswordHistoryRow(entry: item.entry, onCopy: model.copySecret)
                                    }
                                }
                                .padding(.top, ClavigerMetrics.Spacing.xs)
                            }
                            .padding(.horizontal, ClavigerMetrics.Row.inspectorPaddingH)
                            .padding(.vertical, ClavigerMetrics.Row.inspectorPaddingV)
                        }
                    }

                    if detail.creationDate != nil || detail.revisionDate != nil {
                        InspectorSectionCard(title: L10n("item.info.section")) {
                            if let created = detail.creationDate {
                                timestampRow(L10n("item.info.created"), date: created)
                            }
                            if let modified = detail.revisionDate {
                                timestampRow(L10n("item.info.modified"), date: modified)
                            }
                        }
                    }
                }
                .padding(.horizontal, ClavigerMetrics.Spacing.xl)
                .padding(.vertical, ClavigerMetrics.Spacing.lg)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollIndicators(.automatic)
            .accessibilityIdentifier("item-inspector-scroll")
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func timestampRow(_ label: String, date: Date) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: ClavigerMetrics.Spacing.md) {
            Text(label)
                .foregroundStyle(.secondary)
            Spacer(minLength: ClavigerMetrics.Spacing.none)
            Text(ClavigerL10n.formatDate(date, dateStyle: .medium, timeStyle: .short))
                .multilineTextAlignment(.trailing)
        }
        .padding(.horizontal, ClavigerMetrics.Row.inspectorPaddingH)
        .padding(.vertical, ClavigerMetrics.Row.inspectorPaddingV)
        .accessibilityElement(children: .combine)
    }
}

private struct CopiedCuePillView: View {
    var body: some View {
        HStack(spacing: ClavigerMetrics.Spacing.xs) {
            Image(systemName: "checkmark")
                .font(.caption2.weight(.semibold))
            Text(L10n("item.cue.copied"))
                .font(.caption2.weight(.medium))
        }
        .foregroundStyle(Color.green)
        .padding(.horizontal, ClavigerMetrics.Spacing.tight)
        .padding(.vertical, ClavigerMetrics.Spacing.xxs)
        .background(Capsule().fill(Color.green.opacity(ClavigerMetrics.Opacity.badgeTint)))
        .fixedSize()
    }
}

private struct InspectorFieldRow: View {
    let field: ItemField
    let itemID: UUID
    let vaultID: UUID?
    let reprompt: Bool
    let model: VaultModel

    @State private var isHovered = false
    @State private var hoverTask: Task<Void, Never>?
    @State private var copiedTask: Task<Void, Never>?
    @State private var pinnedRevealed = false
    @State private var justCopied = false
    @State private var pushedCursor = false

    private let prefs = ClavigerPreferences.shared

    private var shown: String? { model.revealed[field.id] }
    private var isNotesField: Bool { field.id == "notes" }

    private var isLongSecret: Bool {
        guard field.secret else { return false }
        if field.id == "privateKey" { return true }
        if let s = shown, s.contains("\n") || s.count > 120 { return true }
        if let v = field.value, v.contains("\n") || v.count > 120 { return true }
        return false
    }

    private var isDisplayedRevealed: Bool {
        guard let shown, !shown.isEmpty else { return false }
        return !isLongSecret || pinnedRevealed
    }

    private var clickableURL: URL? {
        guard !field.secret, field.id.hasPrefix("uri-"),
              let raw = (shown ?? field.value)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else { return nil }
        if let url = URL(string: raw), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" {
            return url
        }
        return nil
    }

    private var hoverBackgroundColor: Color {
        guard !isNotesField && (isHovered || justCopied) else { return .clear }
        return Color.primary.opacity(ClavigerMetrics.Opacity.rowHover)
    }

    var body: some View {
        HStack(alignment: isNotesField ? .top : .center, spacing: ClavigerMetrics.Spacing.md) {
            Text(field.localizedLabel)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: ClavigerMetrics.Row.inspectorLabelMaxWidth, alignment: .leading)

            Spacer(minLength: ClavigerMetrics.Spacing.md)

            HStack(alignment: isNotesField ? .top : .center, spacing: ClavigerMetrics.Spacing.sm) {
                valueContent

                if justCopied {
                    CopiedCuePillView()
                        .accessibilityIdentifier("copied-cue-\(field.id)")
                        .transition(.opacity)
                } else if isHovered && canTapOrCopyRow {
                    hoverCueView
                        .transition(.opacity)
                }

                if let url = clickableURL, isHovered {
                    Button {
                        NSWorkspace.shared.open(url)
                    } label: {
                        Image(systemName: "arrow.up.right.square")
                            .font(.system(size: ClavigerMetrics.Icon.sm.size, weight: ClavigerMetrics.Icon.sm.weight))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help(L10n("item.action.open_url"))
                    .accessibilityLabel(L10n("item.action.open_url"))
                    .accessibilityIdentifier("open-url-\(field.id)")
                    .transition(.opacity)
                }
            }
        }
        .padding(.horizontal, ClavigerMetrics.Row.inspectorPaddingH)
        .padding(.vertical, ClavigerMetrics.Row.inspectorPaddingV)
        .background(hoverBackgroundColor)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .animation(.easeOut(duration: 0.12), value: isHovered)
        .animation(.easeOut(duration: 0.12), value: justCopied)
        .animation(.easeOut(duration: 0.12), value: isDisplayedRevealed)
        .onHover { hovering in
            handleHover(hovering)
        }
        .onTapGesture {
            guard canTapOrCopyRow else { return }
            triggerCopy()
        }
        .focusable(canTapOrCopyRow)
        .focusEffectDisabled()
        .onKeyPress(.return) {
            guard canTapOrCopyRow else { return .ignored }
            triggerCopy()
            return .handled
        }
        .onKeyPress(.space) {
            guard canTapOrCopyRow else { return .ignored }
            triggerCopy()
            return .handled
        }
        .onChange(of: itemID) {
            resetTransientState(hideField: true)
        }
        .onChange(of: prefs.revealSecretsOnHover) { _, enabled in
            if !enabled && field.secret && !pinnedRevealed && shown != nil {
                hoverTask?.cancel()
                hoverTask = nil
                model.hide(field.id)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            resetTransientState(hideField: true)
        }
        .onDisappear {
            resetTransientState(hideField: false)
        }
        .accessibilityElement(children: isNotesField ? .contain : .combine)
        .accessibilityAction(named: L10n("item.action.copy_field_fmt", field.localizedLabel)) {
            triggerCopy()
        }
        .contextMenu {
            Button(L10n("item.action.copy_field_fmt", field.localizedLabel), systemImage: "doc.on.doc") {
                triggerCopy()
            }
            if field.secret {
                Button(
                    isDisplayedRevealed
                        ? L10n("item.action.hide_field_fmt", field.localizedLabel)
                        : L10n("item.action.reveal_field_fmt", field.localizedLabel),
                    systemImage: isDisplayedRevealed ? "eye.slash" : "eye"
                ) {
                    togglePinnedReveal()
                }
            }
            if field.id == "password" {
                Button(L10n("app.menu.show_large_type"), systemImage: "textformat.size") {
                    model.activity()
                    model.largeTypeItemTarget = WorkspaceItemRef(vaultID: vaultID, itemID: itemID)
                }
            }
            if let url = clickableURL {
                Button(L10n("item.action.open_url"), systemImage: "arrow.up.right.square") {
                    NSWorkspace.shared.open(url)
                }
            }
        }
    }

    @ViewBuilder
    private var valueContent: some View {
        if let url = clickableURL {
            Text(url.absoluteString)
                .foregroundStyle(Color.accentColor)
                .lineLimit(1)
                .truncationMode(.middle)
                .multilineTextAlignment(.trailing)
                .clavigerLTRData()
                .help(url.absoluteString)
                .accessibilityIdentifier("field-\(field.id)")
        } else if isNotesField {
            if let noteText = shown ?? field.value, !noteText.isEmpty {
                MarkdownNoteView(text: noteText)
                    .accessibilityIdentifier("field-\(field.id)")
            } else {
                Text("••••••••••••")
                    .font(.body.monospaced())
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .clavigerLTRData()
                    .accessibilityIdentifier("field-\(field.id)")
            }
        } else if field.secret {
            if isDisplayedRevealed, let revealedText = shown {
                coloredSecretText(revealedText)
                    .font(.body.monospaced())
                    .lineLimit(pinnedRevealed && isLongSecret ? 4 : 1)
                    .truncationMode(.middle)
                    .multilineTextAlignment(.trailing)
                    .clavigerLTRData()
                    .accessibilityIdentifier("field-\(field.id)")
            } else {
                Text("••••••••••••")
                    .font(.body.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .multilineTextAlignment(.trailing)
                    .clavigerLTRData()
                    .accessibilityIdentifier("field-\(field.id)")
            }
        } else {
            Text(shown ?? field.value ?? "••••••••••••")
                .font(.body)
                .lineLimit(1)
                .truncationMode(.middle)
                .multilineTextAlignment(.trailing)
                .clavigerLTRData()
                .help(shown ?? field.value ?? "")
                .accessibilityIdentifier("field-\(field.id)")
        }
    }

    private var canTapOrCopyRow: Bool {
        !isNotesField || (reprompt && field.secret && (shown ?? field.value) == nil)
    }

    @ViewBuilder
    private var hoverCueView: some View {
        if reprompt && field.secret {
            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                Image(systemName: "lock.fill")
                    .font(.caption2)
                Text(L10n("item.cue.verify_to_copy"))
                    .font(.caption2)
            }
            .foregroundStyle(.secondary)
            .fixedSize()
            .accessibilityIdentifier("verify-cue-\(field.id)")
        } else {
            Text(L10n("item.cue.click_to_copy"))
                .font(.caption2)
                .foregroundStyle(.tertiary)
                .fixedSize()
                .accessibilityIdentifier("copy-cue-\(field.id)")
        }
    }

    private func coloredSecretText(_ secret: String) -> Text {
        guard field.id == "password" else {
            return Text(secret).foregroundStyle(.primary)
        }
        var attributed = AttributedString()
        for ch in secret {
            var part = AttributedString(String(ch))
            if ch.isNumber {
                part.foregroundColor = .blue
            } else if ch.isLetter {
                part.foregroundColor = .primary
            } else {
                part.foregroundColor = .orange
            }
            attributed.append(part)
        }
        return Text(attributed)
    }

    private func handleHover(_ hovering: Bool) {
        isHovered = hovering
        hoverTask?.cancel()
        hoverTask = nil

        if !isNotesField {
            if hovering && !pushedCursor {
                NSCursor.pointingHand.push()
                pushedCursor = true
            } else if !hovering && pushedCursor {
                NSCursor.pop()
                pushedCursor = false
            }
        }

        guard field.secret, !isNotesField else { return }

        if hovering {
            // Security invariant: reprompt == 1 NEVER reveals on hover; privacy toggle & long-secret guard enforced.
            guard !reprompt, prefs.revealSecretsOnHover, !isLongSecret, shown == nil else { return }
            hoverTask = Task {
                try? await Task.sleep(for: .milliseconds(120))
                guard !Task.isCancelled else { return }
                await MainActor.run {
                    guard isHovered, !reprompt, prefs.revealSecretsOnHover, !isLongSecret else { return }
                    model.request(.reveal(field: field.id), item: itemID, vaultID: vaultID, useExplicitVaultID: true)
                }
            }
        } else {
            if !pinnedRevealed && shown != nil {
                model.hide(field.id)
            }
        }
    }

    private func triggerCopy() {
        model.request(.copy(field: field.id), item: itemID, vaultID: vaultID, useExplicitVaultID: true)
        guard !reprompt else { return }
        copiedTask?.cancel()
        justCopied = true
        copiedTask = Task {
            try? await Task.sleep(for: .milliseconds(1200))
            guard !Task.isCancelled else { return }
            await MainActor.run {
                justCopied = false
            }
        }
    }

    private func togglePinnedReveal() {
        hoverTask?.cancel()
        hoverTask = nil
        if isDisplayedRevealed {
            pinnedRevealed = false
            model.hide(field.id)
        } else {
            pinnedRevealed = true
            if shown == nil {
                model.request(.reveal(field: field.id), item: itemID, vaultID: vaultID, useExplicitVaultID: true)
            }
        }
    }

    private func resetTransientState(hideField: Bool) {
        hoverTask?.cancel()
        hoverTask = nil
        copiedTask?.cancel()
        copiedTask = nil
        isHovered = false
        pinnedRevealed = false
        justCopied = false
        if pushedCursor {
            NSCursor.pop()
            pushedCursor = false
        }
        if hideField && field.secret && shown != nil {
            model.hide(field.id)
        }
    }
}

private struct LargeTypeSheet: View {
    let title: String
    let value: String
    let onCopy: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    private let columns = [GridItem(.adaptive(minimum: ClavigerMetrics.LargeType.cellMinWidth, maximum: ClavigerMetrics.LargeType.cellMaxWidth), spacing: ClavigerMetrics.Spacing.tight)]

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
            HStack {
                Text(title)
                    .font(.headline)
                Spacer()
                Text(L10nPlural("largetype.characters.count", count: value.count))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }

            ScrollView {
                LazyVGrid(columns: columns, alignment: .leading, spacing: ClavigerMetrics.LargeType.gridSpacing) {
                    ForEach(Array(value.enumerated()), id: \.offset) { index, ch in
                        VStack(spacing: ClavigerMetrics.Spacing.xxs) {
                            Text(String(ch))
                                .font(ClavigerMetrics.Typography.largeTypeGlyphFont)
                                .foregroundStyle(color(for: ch))
                            Text("\(index + 1)")
                                .font(ClavigerMetrics.Typography.microFont)
                                .foregroundStyle(.secondary)
                        }
                        .frame(minWidth: ClavigerMetrics.LargeType.cellBoxMinWidth, minHeight: ClavigerMetrics.LargeType.cellBoxMinHeight)
                        .background(
                            RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.subtle, style: .continuous)
                                .fill(.quaternary.opacity(ClavigerMetrics.Opacity.half))
                        )
                    }
                }
                .padding(.vertical, ClavigerMetrics.Spacing.xs)
                .clavigerLTRData()
            }
            .frame(maxHeight: ClavigerMetrics.LargeType.scrollMaxHeight)

            HStack {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    Label(L10n("largetype.letters"), systemImage: "circle.fill").foregroundStyle(.primary)
                    Label(L10n("largetype.digits"), systemImage: "circle.fill").foregroundStyle(.blue)
                    Label(L10n("largetype.symbols"), systemImage: "circle.fill").foregroundStyle(.orange)
                }
                .font(.caption2)
                Spacer()
                Button(L10n("common.copy")) {
                    onCopy(value)
                }
                Button(L10n("common.done")) { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(ClavigerMetrics.Spacing.xl)
        .frame(
            minWidth: ClavigerMetrics.Sheet.largeTypeMinWidth,
            idealWidth: ClavigerMetrics.Sheet.largeTypeIdealWidth,
            minHeight: ClavigerMetrics.Sheet.largeTypeMinHeight,
            idealHeight: ClavigerMetrics.Sheet.largeTypeIdealHeight
        )
    }

    private func color(for ch: Character) -> Color {
        if ch.isNumber { return .blue }
        if ch.isLetter { return .primary }
        return .orange
    }
}

private struct InspectorPasskeyRow: View {
    let passkey: PasskeySummary

    private var accountLabel: String? {
        if let name = passkey.userName, !name.isEmpty {
            if let display = passkey.userDisplayName, !display.isEmpty, display != name {
                return "\(display) (\(name))"
            }
            return name
        }
        if let display = passkey.userDisplayName, !display.isEmpty {
            return display
        }
        return nil
    }

    var body: some View {
        HStack(spacing: ClavigerMetrics.Spacing.md) {
            Image(systemName: "person.badge.key.fill")
                .font(.system(size: ClavigerMetrics.Icon.sm.size, weight: ClavigerMetrics.Icon.sm.weight))
                .frame(width: ClavigerMetrics.Icon.sm.box, height: ClavigerMetrics.Icon.sm.box)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                Text(passkey.rpId)
                    .font(.body)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .clavigerLTRData()
                if let accountLabel {
                    Text(accountLabel)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                        .clavigerLTRData()
                }
            }
            Spacer(minLength: ClavigerMetrics.Spacing.sm)
            if let created = passkey.creationDate {
                Text(created.formatted(date: .abbreviated, time: .omitted))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("passkey-\(passkey.id)")
    }
}

private struct PasswordHistoryRow: View {
    let entry: PasswordHistoryEntry
    let onCopy: (String) -> Void

    @State private var isHovered = false
    @State private var hoverRevealed = false
    @State private var pinnedRevealed = false
    @State private var justCopied = false
    @State private var hoverTask: Task<Void, Never>?
    @State private var copiedTask: Task<Void, Never>?
    @State private var pushedCursor = false

    private let prefs = ClavigerPreferences.shared

    private var isLongSecret: Bool {
        entry.password.contains("\n") || entry.password.count > 120
    }

    private var isDisplayedRevealed: Bool {
        (hoverRevealed && !isLongSecret) || pinnedRevealed
    }

    @MainActor
    private enum TimestampParser {
        static let fractional: ISO8601DateFormatter = {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            return formatter
        }()
        static let plain = ISO8601DateFormatter()

        static func parse(_ raw: String) -> Date? {
            fractional.date(from: raw) ?? plain.date(from: raw)
        }
    }

    private var formattedDate: String {
        guard let raw = entry.lastUsedDate else { return L10n("item.field.previous_password") }
        if let date = TimestampParser.parse(raw) {
            return ClavigerL10n.formatDate(date, dateStyle: .medium, timeStyle: .short)
        }
        return raw
    }

    var body: some View {
        HStack(spacing: ClavigerMetrics.Spacing.md) {
            Text(formattedDate)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: ClavigerMetrics.Row.historyTimestampMaxWidth, alignment: .leading)

            Spacer(minLength: ClavigerMetrics.Spacing.md)

            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                Text(isDisplayedRevealed ? entry.password : "••••••••••••")
                    .font(.body.monospaced())
                    .foregroundStyle(isDisplayedRevealed ? .primary : .secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .clavigerLTRData()

                if justCopied {
                    CopiedCuePillView()
                        .transition(.opacity)
                } else if isHovered {
                    Text(L10n("item.cue.click_to_copy"))
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                        .fixedSize()
                        .transition(.opacity)
                }
            }
        }
        .padding(.horizontal, ClavigerMetrics.Spacing.xs)
        .padding(.vertical, ClavigerMetrics.Spacing.xxs)
        .background(
            RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.subtle, style: .continuous)
                .fill((isHovered || justCopied) ? Color.primary.opacity(ClavigerMetrics.Opacity.rowHover) : .clear)
        )
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .animation(.easeOut(duration: 0.12), value: isHovered)
        .animation(.easeOut(duration: 0.12), value: justCopied)
        .animation(.easeOut(duration: 0.12), value: isDisplayedRevealed)
        .onHover { hovering in
            isHovered = hovering
            hoverTask?.cancel()
            hoverTask = nil
            if hovering && !pushedCursor {
                NSCursor.pointingHand.push()
                pushedCursor = true
            } else if !hovering && pushedCursor {
                NSCursor.pop()
                pushedCursor = false
            }
            if hovering {
                guard prefs.revealSecretsOnHover, !isLongSecret else { return }
                hoverTask = Task {
                    try? await Task.sleep(for: .milliseconds(120))
                    guard !Task.isCancelled else { return }
                    await MainActor.run {
                        guard isHovered, prefs.revealSecretsOnHover, !isLongSecret else { return }
                        hoverRevealed = true
                    }
                }
            } else {
                hoverRevealed = false
            }
        }
        .onTapGesture {
            triggerCopy()
        }
        .focusable()
        .focusEffectDisabled()
        .onKeyPress(.return) {
            triggerCopy()
            return .handled
        }
        .onKeyPress(.space) {
            triggerCopy()
            return .handled
        }
        .onChange(of: prefs.revealSecretsOnHover) { _, enabled in
            if !enabled {
                hoverTask?.cancel()
                hoverTask = nil
                hoverRevealed = false
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            resetState()
        }
        .onDisappear {
            resetState()
        }
        .contextMenu {
            Button(L10n("item.action.copy_prev_password"), systemImage: "doc.on.doc") {
                triggerCopy()
            }
            Button(
                isDisplayedRevealed ? L10n("item.action.hide_prev_password") : L10n("item.action.reveal_prev_password"),
                systemImage: isDisplayedRevealed ? "eye.slash" : "eye"
            ) {
                if isDisplayedRevealed {
                    pinnedRevealed = false
                    hoverRevealed = false
                } else {
                    pinnedRevealed = true
                }
            }
        }
    }

    private func triggerCopy() {
        onCopy(entry.password)
        copiedTask?.cancel()
        justCopied = true
        copiedTask = Task {
            try? await Task.sleep(for: .milliseconds(1200))
            guard !Task.isCancelled else { return }
            await MainActor.run {
                justCopied = false
            }
        }
    }

    private func resetState() {
        hoverTask?.cancel()
        hoverTask = nil
        copiedTask?.cancel()
        copiedTask = nil
        isHovered = false
        hoverRevealed = false
        pinnedRevealed = false
        justCopied = false
        if pushedCursor {
            NSCursor.pop()
            pushedCursor = false
        }
    }
}

private struct TOTPRow: View {
    let itemID: UUID
    let vaultID: UUID?
    let reprompt: Bool
    let model: VaultModel

    @State private var isHovered = false
    @State private var justCopied = false
    @State private var copiedTask: Task<Void, Never>?
    @State private var pushedCursor = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let period = max(Int(model.code?.period ?? 30), 1)
            let elapsed = Int(context.date.timeIntervalSince1970) % period
            let remaining = period - elapsed
            let progress = Double(remaining) / Double(period)

            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Text(L10n("item.field.otp"))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: ClavigerMetrics.Row.inspectorLabelMaxWidth, alignment: .leading)

                Spacer(minLength: ClavigerMetrics.Spacing.md)

                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    if model.code != nil {
                        ZStack {
                            Circle()
                                .stroke(.quaternary, lineWidth: ClavigerMetrics.TOTP.ringStroke)
                            Circle()
                                .trim(from: 0, to: progress)
                                .stroke(remaining <= ClavigerMetrics.TOTP.expiringThresholdSec ? Color.orange : Color.accentColor,
                                        style: StrokeStyle(lineWidth: ClavigerMetrics.TOTP.ringStroke, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                            Text("\(remaining)")
                                .font(ClavigerMetrics.Typography.microSemiboldDigit)
                                .foregroundStyle(remaining <= ClavigerMetrics.TOTP.expiringThresholdSec ? .orange : .secondary)
                        }
                        .frame(width: ClavigerMetrics.TOTP.ringSize, height: ClavigerMetrics.TOTP.ringSize)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(L10n("item.otp.expires_in"))
                        .accessibilityValue(L10nPlural("otp.seconds_remaining.count", count: remaining))
                    }

                    Text(model.code?.code ?? "••• •••")
                        .font(.title3.weight(.medium).monospacedDigit())
                        .foregroundStyle(model.code != nil ? .primary : .secondary)
                        .clavigerLTRData()
                        .accessibilityIdentifier("item-totp")

                    if justCopied {
                        CopiedCuePillView()
                            .transition(.opacity)
                    } else if isHovered {
                        if reprompt && model.code == nil {
                            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                                Image(systemName: "lock.fill")
                                    .font(.caption2)
                                Text(L10n("item.cue.verify_to_copy"))
                                    .font(.caption2)
                            }
                            .foregroundStyle(.secondary)
                            .fixedSize()
                            .transition(.opacity)
                        } else {
                            Text(L10n("item.cue.click_to_copy"))
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                                .fixedSize()
                                .transition(.opacity)
                        }
                    }
                }
            }
            .padding(.horizontal, ClavigerMetrics.Row.inspectorPaddingH)
            .padding(.vertical, ClavigerMetrics.Row.inspectorPaddingV)
            .background((isHovered || justCopied) ? Color.primary.opacity(ClavigerMetrics.Opacity.rowHover) : .clear)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .animation(.easeOut(duration: 0.12), value: isHovered)
            .animation(.easeOut(duration: 0.12), value: justCopied)
            .onHover { hovering in
                isHovered = hovering
                if hovering && !pushedCursor {
                    NSCursor.pointingHand.push()
                    pushedCursor = true
                } else if !hovering && pushedCursor {
                    NSCursor.pop()
                    pushedCursor = false
                }
            }
            .onTapGesture {
                triggerCopy()
            }
            .focusable()
            .focusEffectDisabled()
            .onKeyPress(.return) {
                triggerCopy()
                return .handled
            }
            .onKeyPress(.space) {
                triggerCopy()
                return .handled
            }
            .onDisappear {
                copiedTask?.cancel()
                copiedTask = nil
                isHovered = false
                justCopied = false
                if pushedCursor {
                    NSCursor.pop()
                    pushedCursor = false
                }
            }
            .contextMenu {
                Button(L10n("item.action.copy_otp"), systemImage: "doc.on.doc") {
                    triggerCopy()
                }
                if reprompt && model.code == nil {
                    Button(L10n("item.action.reveal_otp"), systemImage: "eye") {
                        model.request(.showTOTP, item: itemID, vaultID: vaultID, useExplicitVaultID: true)
                    }
                }
            }
        }
    }

    private func triggerCopy() {
        model.request(.copyTOTP, item: itemID, vaultID: vaultID, useExplicitVaultID: true)
        guard !(reprompt && model.code == nil) else { return }
        copiedTask?.cancel()
        justCopied = true
        copiedTask = Task {
            try? await Task.sleep(for: .milliseconds(1200))
            guard !Task.isCancelled else { return }
            await MainActor.run {
                justCopied = false
            }
        }
    }
}

private struct LifecycleItemSheet: View {
    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    let itemID: UUID
    let vaultID: UUID?
    let action: ItemLifecycleAction
    @State private var password = ""
    @State private var errorMessage: String?
    @State private var submitting = false
    @FocusState private var focused: Bool

    private var title: String {
        switch action {
        case .archive: L10n("item.action.archive")
        case .unarchive: L10n("item.action.restore_to_vault")
        case .trash: L10n("item.action.move_to_trash")
        case .restore: L10n("item.action.restore_item")
        }
    }

    private var confirmLabel: String {
        switch action {
        case .archive: L10n("common.archive")
        case .unarchive, .restore: L10n("common.restore")
        case .trash: L10n("item.action.move_to_trash")
        }
    }

    private var promptText: String {
        switch action {
        case .archive: L10n("item.lifecycle.archive_prompt")
        case .unarchive: L10n("item.lifecycle.unarchive_prompt")
        case .trash: L10n("item.lifecycle.trash_prompt")
        case .restore: L10n("item.lifecycle.restore_trash_prompt")
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField(L10n("auth.master_password_title"), text: $password)
                        .focused($focused)
                        .onSubmit(submit)
                        .disabled(submitting)
                } header: {
                    Text(title)
                } footer: {
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.tight) {
                        Text(promptText)
                        if let errorMessage {
                            Label(errorMessage, systemImage: "exclamationmark.circle")
                                .foregroundStyle(.red)
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel")) { dismiss() }
                        .disabled(submitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(confirmLabel, role: action == .trash ? .destructive : nil, action: submit)
                        .disabled(password.isEmpty || submitting)
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.lifecycleMinHeight,
            idealHeight: ClavigerMetrics.Sheet.lifecycleIdealHeight
        )
        .onAppear { focused = true }
    }

    private func submit() {
        guard !password.isEmpty, !submitting else { return }
        submitting = true
        errorMessage = nil
        let secret = password
        Task {
            defer { submitting = false }
            do {
                try await model.changeItemLifecycle(itemID, vaultID: vaultID, action: action, password: secret)
                password = ""
                dismiss()
            } catch {
                errorMessage = (error as? PilotError)?.errorDescription ?? L10n("item.lifecycle.update_error")
                focused = true
            }
        }
    }
}

private enum QuickTemplate: String, CaseIterable, Identifiable {
    case sshKey = "SSH Key"
    case apiCredential = "API Credential"
    case server = "Server"
    case database = "Database"
    case softwareLicense = "Software License"
    case document = "Document"

    var id: String { rawValue }

    var localizedTitle: String {
        switch self {
        case .sshKey: L10n("item.kind.ssh_key")
        case .apiCredential: L10n("editor.template.api_credential")
        case .server: L10n("auth.mode.server")
        case .database: L10n("editor.template.database")
        case .softwareLicense: L10n("editor.template.software_license")
        case .document: L10n("editor.template.document")
        }
    }

    var fields: [EditableCustomField] {
        switch self {
        case .sshKey:
            [
                .init(name: L10n("editor.template.public_key"), value: "", type: 0),
                .init(name: L10n("editor.template.private_key"), value: "", type: 1),
                .init(name: L10n("editor.template.fingerprint"), value: "", type: 0),
                .init(name: L10n("editor.template.passphrase"), value: "", type: 1),
            ]
        case .apiCredential:
            [
                .init(name: L10n("editor.template.endpoint"), value: "", type: 0),
                .init(name: L10n("editor.template.api_key"), value: "", type: 1),
                .init(name: L10n("editor.template.api_secret"), value: "", type: 1),
                .init(name: L10n("editor.template.token"), value: "", type: 1),
            ]
        case .server:
            [
                .init(name: L10n("editor.template.hostname"), value: "", type: 0),
                .init(name: L10n("editor.template.port"), value: "22", type: 0),
                .init(name: L10n("item.field.username"), value: "", type: 0),
                .init(name: L10n("item.field.password"), value: "", type: 1),
            ]
        case .database:
            [
                .init(name: L10n("common.type"), value: "", type: 0),
                .init(name: L10n("auth.mode.server"), value: "", type: 0),
                .init(name: L10n("editor.template.port"), value: "", type: 0),
                .init(name: L10n("editor.template.database"), value: "", type: 0),
                .init(name: L10n("item.field.username"), value: "", type: 0),
                .init(name: L10n("item.field.password"), value: "", type: 1),
            ]
        case .softwareLicense:
            [
                .init(name: L10n("editor.template.version"), value: "", type: 0),
                .init(name: L10n("editor.template.license_key"), value: "", type: 1),
                .init(name: L10n("editor.template.licensed_to"), value: "", type: 0),
                .init(name: L10n("editor.template.order_number"), value: "", type: 0),
            ]
        case .document:
            [
                .init(name: L10n("editor.template.document_type"), value: "", type: 0),
                .init(name: L10n("editor.template.reference_number"), value: "", type: 0),
                .init(name: L10n("editor.template.issued_by"), value: "", type: 0),
                .init(name: L10n("editor.template.expiry_date"), value: "", type: 0),
            ]
        }
    }
}

private enum ItemFormSpecs {
    static var cardFields: [(key: String, label: String, secret: Bool)] {
        [
            ("cardholderName", L10n("item.field.cardholder_name"), false),
            ("brand", L10n("item.field.card_brand"), false),
            ("number", L10n("item.field.card_number"), true),
            ("expMonth", L10n("item.field.exp_month"), false),
            ("expYear", L10n("item.field.exp_year"), false),
            ("code", L10n("item.field.security_code_cvv"), true),
        ]
    }

    static var identityPrimary: [(key: String, label: String, secret: Bool)] {
        [
            ("title", L10n("item.field.title"), false),
            ("firstName", L10n("item.field.first_name"), false),
            ("middleName", L10n("item.field.middle_name"), false),
            ("lastName", L10n("item.field.last_name"), false),
            ("username", L10n("item.field.username"), false),
            ("company", L10n("item.field.company"), false),
            ("email", L10n("item.field.email"), false),
            ("phone", L10n("item.field.phone"), false),
            ("ssn", L10n("item.field.ssn_full"), true),
            ("passportNumber", L10n("item.field.passport_number"), true),
            ("licenseNumber", L10n("item.field.license_number"), true),
        ]
    }

    static var identityAddress: [(key: String, label: String)] {
        [
            ("address1", L10n("item.field.address_1")),
            ("address2", L10n("item.field.address_2")),
            ("address3", L10n("item.field.address_3")),
            ("city", L10n("item.field.city")),
            ("state", L10n("item.field.state_province")),
            ("postalCode", L10n("item.field.postal_code")),
            ("country", L10n("item.field.country")),
        ]
    }
}

private struct LoginPasswordInputGroup: View {
    @Binding var password: String
    @State private var showPassword = false
    @State private var showGenerator = false

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.tight) {
            HStack(spacing: ClavigerMetrics.Spacing.tight) {
                if showPassword {
                    TextField(L10n("item.field.password"), text: $password)
                        .font(.body.monospaced())
                } else {
                    SecureField(L10n("item.field.password"), text: $password)
                }
                ClavigerIconButton(
                    title: showPassword ? L10n("editor.hide_password") : L10n("editor.show_password"),
                    systemName: showPassword ? "eye.slash" : "eye",
                    helpText: showPassword ? L10n("editor.hide_password") : L10n("editor.show_password"),
                    isEmphasized: showPassword
                ) {
                    showPassword.toggle()
                }
                Button(L10n("editor.generate_password"), systemImage: "dice") {
                    showGenerator.toggle()
                }
                .clavigerIconAction()
                .help(L10n("editor.generate_password"))
                .accessibilityLabel(L10n("editor.generate_password"))
                .popover(isPresented: $showGenerator) {
                    InlineGeneratorPopover(password: $password, showPassword: $showPassword)
                        .frame(width: ClavigerMetrics.Popover.generatorWidth,
                               height: ClavigerMetrics.Popover.generatorHeight)
                }
            }
            PasswordStrengthMeter(password: password)
        }
    }
}

private struct WebsiteURIsSection: View {
    @Binding var uris: [EditableURI]

    var body: some View {
        Section(L10n("item.section.websites")) {
            ForEach($uris) { $entry in
                HStack(spacing: ClavigerMetrics.Spacing.tight) {
                    TextField(L10n("item.section.website"), text: $entry.uri, prompt: Text("https://example.com"))
                        .clavigerLTRData()
                    URIMatchPicker(match: $entry.match)
                    ClavigerIconButton(
                        title: L10n("editor.remove_website"),
                        systemName: "minus.circle",
                        helpText: L10n("editor.remove_website")
                    ) {
                        uris.removeAll { $0.id == entry.id }
                    }
                }
            }
            Button(L10n("editor.add_website"), systemImage: "plus") {
                uris.append(EditableURI(uri: "", match: ClavigerPreferences.shared.defaultURIMatch))
            }
        }
    }
}

private struct CustomFieldsEditorSection: View {
    let kind: ItemKind
    @Binding var customFields: [EditableCustomField]

    var body: some View {
        Section(L10n("item.section.custom_fields")) {
            let linkedOptions = EditableCustomField.linkedFieldOptions(for: kind)
            ForEach($customFields) { $field in
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        TextField(L10n("common.name"), text: $field.name)
                            .layoutPriority(1)
                        Picker(L10n("common.type"), selection: $field.type) {
                            Text(L10n("editor.field.text")).tag(0)
                            Text(L10n("editor.field.hidden")).tag(1)
                            Text(L10n("editor.field.boolean")).tag(2)
                            if !linkedOptions.isEmpty {
                                Text(L10n("editor.field.linked")).tag(3)
                            }
                        }
                        .labelsHidden()
                        .fixedSize(horizontal: true, vertical: false)
                        ClavigerIconButton(
                            title: L10n("editor.field.delete"),
                            systemName: "trash",
                            helpText: L10n("editor.field.delete")
                        ) {
                            customFields.removeAll { $0.id == field.id }
                        }
                    }
                    if field.type == 3, !linkedOptions.isEmpty {
                        Picker(L10n("editor.field.linked_field"), selection: Binding(
                            get: { field.linkedId ?? linkedOptions[0].id },
                            set: { field.linkedId = $0 }
                        )) {
                            ForEach(linkedOptions, id: \.id) { opt in
                                Text(opt.label).tag(opt.id)
                            }
                        }
                        .labelsHidden()
                    } else if field.type == 2 {
                        Toggle(L10n("common.enabled"), isOn: Binding(
                            get: { field.value == "true" },
                            set: { field.value = $0 ? "true" : "false" }
                        ))
                    } else if field.type == 1 {
                        SecureField(L10n("common.value"), text: $field.value)
                    } else {
                        TextField(L10n("common.value"), text: $field.value)
                    }
                }
                .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
            }
            Button(L10n("editor.field.add"), systemImage: "plus") {
                customFields.append(EditableCustomField(name: "", value: "", type: 0))
            }
        }
    }
}

private struct NewItemSheet: View {
    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    @State private var kind: ItemKind = .login
    @State private var name = ""
    @State private var folderID: UUID?
    @State private var favorite = false
    @State private var reprompt = false
    @State private var username = ""
    @State private var password = ""
    @State private var totp = ""
    @State private var uris: [EditableURI] = [EditableURI(uri: "", match: ClavigerPreferences.shared.defaultURIMatch)]
    @State private var cardFields: [String: String] = [:]
    @State private var identityFields: [String: String] = [:]
    @State private var sshPrivateKey = ""
    @State private var sshPublicKey = ""
    @State private var sshFingerprint = ""
    @State private var tags: [String] = []
    @State private var customFields: [EditableCustomField] = []
    @State private var pendingAttachments: [URL] = []
    @State private var notes = ""
    @State private var passwordProof = ""
    @State private var saveProofRequested = false
    @State private var createdItemID: UUID?
    @State private var createdBaseline: CreatedItemFormState?
    @State private var needsSecondaryEdits = false
    @State private var needsSyncRefresh = false
    @State private var journaledAttachmentURL: URL?
    @State private var initialSubmissionAttempt: CreatedItemDraftSnapshot?
    @State private var unconfirmedAttachmentDrop = false
    @State private var discardingAttachment = false
    @State private var saving = false
    @State private var confirmDiscard = false
    @State private var confirmCloseCreateCheck = false
    @State private var confirmResetCreateHistory = false

    private let initialOTPAuth: OTPAuthPayload?

    init(model: VaultModel, initialOTPAuth: OTPAuthPayload? = nil) {
        self.model = model
        self.initialOTPAuth = initialOTPAuth
        _kind = State(initialValue: .login)
        _name = State(initialValue: initialOTPAuth?.suggestedName ?? "")
        _username = State(initialValue: initialOTPAuth?.account ?? "")
        _totp = State(initialValue: initialOTPAuth?.rawValue ?? "")
    }

    private var needsPasswordProof: Bool {
        saveProofRequested || (reprompt && (!pendingAttachments.isEmpty || createdItemID != nil))
    }

    private var hasUnsavedInput: Bool {
        createdItemID != nil ||
        unconfirmedAttachmentDrop ||
        !name.isEmpty || !username.isEmpty || !password.isEmpty || !totp.isEmpty || !notes.isEmpty ||
        !uris.allSatisfy { $0.uri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ||
        !cardFields.values.allSatisfy(\.isEmpty) || !identityFields.values.allSatisfy(\.isEmpty) ||
        !sshPrivateKey.isEmpty || !sshPublicKey.isEmpty || !tags.isEmpty ||
        !customFields.isEmpty || !pendingAttachments.isEmpty
    }

    private var creationStateReady: Bool {
        if createdItemID != nil { return true }
        let state = model.vault?.itemCreation ?? .available
        if initialSubmissionAttempt != nil {
            return state != .historyUnavailable && state != .unavailable
        }
        return state == .available
    }

    private var canSave: Bool {
        guard !unconfirmedAttachmentDrop, creationStateReady else { return false }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, !saving, !discardingAttachment else { return false }
        if needsPasswordProof && passwordProof.isEmpty { return false }
        if kind == .login { return !password.isEmpty || !totp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if kind == .sshKey { return !sshPrivateKey.isEmpty || !sshPublicKey.isEmpty }
        return true
    }

    private func binding(for dict: Binding<[String: String]>, key: String) -> Binding<String> {
        Binding(get: { dict.wrappedValue[key] ?? "" }, set: { dict.wrappedValue[key] = $0 })
    }

    var body: some View {
        NavigationStack {
            Form {
                if let alert = model.alert {
                    Section {
                        Label(alert, systemImage: "exclamationmark.circle")
                            .foregroundStyle(.red)
                    }
                }
                if createdItemID == nil, let creationState = model.vault?.itemCreation, creationState != .available {
                    Section {
                        switch creationState {
                        case .saved:
                            Label(L10n("vault.save_check.previous_saved"), systemImage: "checkmark.circle")
                                .foregroundStyle(.secondary)
                            if initialSubmissionAttempt == nil {
                                Button(L10n("common.continue")) {
                                    Task { await model.acknowledgeCreate() }
                                }
                            }
                        case .historyUnavailable:
                            Label(L10n("vault.save_check.history_unavailable"), systemImage: "exclamationmark.triangle")
                                .foregroundStyle(.secondary)
                            Button(L10n("vault.save_check.reset_button")) {
                                confirmResetCreateHistory = true
                            }
                        case .uncertain:
                            Label(L10n("vault.save_check.unconfirmed_sync"), systemImage: "arrow.triangle.2.circlepath")
                                .foregroundStyle(.secondary)
                            Button(L10n("vault.toolbar.sync_now")) {
                                model.sync()
                            }
                            Button(L10n("vault.save_check.close_button")) {
                                confirmCloseCreateCheck = true
                            }
                        case .available, .unavailable:
                            EmptyView()
                        }
                    }
                }
                Group {
                Section(L10n("item.section.item")) {
                    Picker(L10n("common.type"), selection: $kind) {
                        Text(L10n("item.kind.login")).tag(ItemKind.login)
                        Text(L10n("item.kind.card")).tag(ItemKind.card)
                        Text(L10n("item.kind.identity")).tag(ItemKind.identity)
                        Text(L10n("item.kind.note")).tag(ItemKind.note)
                        Text(L10n("item.kind.ssh_key")).tag(ItemKind.sshKey)
                    }
                    .pickerStyle(.segmented)
                    .disabled(saving || createdItemID != nil || initialSubmissionAttempt != nil)
                    Menu(L10n("editor.quick_template"), systemImage: "square.grid.2x2") {
                        ForEach(QuickTemplate.allCases) { template in
                            Button(template.localizedTitle) {
                                guard !saving, createdItemID == nil, initialSubmissionAttempt == nil else { return }
                                kind = .note
                                if name.isEmpty { name = template.localizedTitle }
                                customFields = template.fields
                            }
                        }
                    }
                    .disabled(saving || createdItemID != nil || initialSubmissionAttempt != nil)
                    TextField(L10n("common.name"), text: $name)
                    if let folders = model.vault?.folders, !folders.isEmpty {
                        Picker(L10n("editor.folder"), selection: $folderID) {
                            Text(L10n("editor.no_folder")).tag(nil as UUID?)
                            ForEach(folders) { folder in
                                Text(folder.name).tag(Optional(folder.id))
                            }
                        }
                    }
                    Toggle(L10n("item.badge.favorite"), isOn: $favorite)
                    Toggle(L10n("item.reprompt.toggle"), isOn: $reprompt)
                }

                switch kind {
                case .login:
                    Section(L10n("item.section.credentials")) {
                        TextField(L10n("item.field.username"), text: $username)
                        LoginPasswordInputGroup(password: $password)
                        OTPFieldEditor(totp: $totp)
                    }
                    WebsiteURIsSection(uris: $uris)

                case .card:
                    Section(L10n("item.section.card_details")) {
                        ForEach(ItemFormSpecs.cardFields, id: \.key) { spec in
                            if spec.secret {
                                SecureField(spec.label, text: binding(for: $cardFields, key: spec.key))
                            } else {
                                TextField(spec.label, text: binding(for: $cardFields, key: spec.key))
                            }
                        }
                    }

                case .identity:
                    Section(L10n("item.kind.identity")) {
                        ForEach(ItemFormSpecs.identityPrimary, id: \.key) { spec in
                            if spec.secret {
                                SecureField(spec.label, text: binding(for: $identityFields, key: spec.key))
                            } else {
                                TextField(spec.label, text: binding(for: $identityFields, key: spec.key))
                            }
                        }
                    }
                    Section(L10n("item.section.address")) {
                        ForEach(ItemFormSpecs.identityAddress, id: \.key) { spec in
                            TextField(spec.label, text: binding(for: $identityFields, key: spec.key))
                        }
                    }

                case .sshKey:
                    SSHKeyEditorSection(
                        privateKey: $sshPrivateKey,
                        publicKey: $sshPublicKey,
                        fingerprint: $sshFingerprint,
                        itemName: name
                    )

                case .note:
                    EmptyView()
                }

                Section(L10n("nav.tags")) {
                    TagPillEditor(tags: $tags, suggestions: model.allWorkspaceTags.map(\.tag))
                }

                Section(L10n("item.field.notes")) {
                    TextField(L10n("item.field.notes"), text: $notes, axis: .vertical)
                        .lineLimit(ClavigerMetrics.Control.notesMinLines...ClavigerMetrics.Control.notesMaxLines)
                }

                CustomFieldsEditorSection(kind: kind, customFields: $customFields)

                Section(L10n("item.section.attachments")) {
                    if pendingAttachments.isEmpty {
                        Label(L10n("editor.staged_attachments.empty"), systemImage: "paperclip")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(pendingAttachments, id: \.self) { url in
                            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                                Label(url.lastPathComponent, systemImage: "doc")
                                    .lineLimit(1)
                                Spacer()
                                if let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) {
                                    Text(ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                ClavigerIconButton(
                                    title: L10n("attachments.remove_fmt", url.lastPathComponent),
                                    systemName: "xmark.circle",
                                    helpText: L10n("editor.staged_attachments.remove")
                                ) {
                                    if let existingID = createdItemID, journaledAttachmentURL == url {
                                        Task { @MainActor in
                                            discardingAttachment = true
                                            defer { discardingAttachment = false }
                                            if await model.discardAttachmentRecovery(item: existingID, vaultID: nil) {
                                                pendingAttachments.removeAll { $0 == url }
                                                journaledAttachmentURL = nil
                                            }
                                        }
                                    } else {
                                        pendingAttachments.removeAll { $0 == url }
                                    }
                                }
                                .disabled(saving || discardingAttachment)
                            }
                        }
                    }
                    Button(L10n("attachments.attach_file"), systemImage: "paperclip") {
                        let panel = NSOpenPanel()
                        panel.canChooseDirectories = false
                        panel.allowsMultipleSelection = true
                        panel.prompt = L10n("common.attach")
                        if panel.runModal() == .OK {
                            for url in panel.urls where !pendingAttachments.contains(url) {
                                pendingAttachments.append(url)
                            }
                        }
                    }
                }
                if needsPasswordProof {
                    Section(L10n("editor.verify_master_password")) {
                        SecureField(L10n("auth.master_password_title"), text: $passwordProof)
                    }
                }
                }
                .disabled(unconfirmedAttachmentDrop)
            }
            .disabled(saving || discardingAttachment)
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel")) {
                        if hasUnsavedInput && !unconfirmedAttachmentDrop { confirmDiscard = true } else { dismiss() }
                    }
                    .disabled(saving || discardingAttachment)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if unconfirmedAttachmentDrop {
                        Button(L10n("common.done")) { dismiss() }
                    } else {
                        Button(L10n("common.save"), action: save)
                            .disabled(!canSave)
                    }
                }
            }
            .alert(L10n("common.discard_changes.title"), isPresented: $confirmDiscard) {
                Button(L10n("common.discard_changes.confirm"), role: .destructive) {
                    if let createdItemID { model.selectCreatedPrimaryItem(createdItemID) }
                    dismiss()
                }
                Button(L10n("common.discard_changes.keep"), role: .cancel) {}
            }
            .alert(L10n("vault.save_check.close_title"), isPresented: $confirmCloseCreateCheck) {
                Button(L10n("vault.save_check.keep_checking"), role: .cancel) {}
                Button(L10n("vault.save_check.close_button")) {
                    Task {
                        await model.acknowledgeCreate(closeUnconfirmed: true)
                        if model.vault?.itemCreation == .available {
                            initialSubmissionAttempt = nil
                        }
                    }
                }
            } message: {
                Text(L10n("vault.save_check.close_message"))
            }
            .alert(L10n("vault.save_check.reset_title"), isPresented: $confirmResetCreateHistory) {
                Button(L10n("common.cancel"), role: .cancel) {}
                Button(L10n("vault.save_check.reset_button")) {
                    Task {
                        await model.acknowledgeCreate(resetHistory: true)
                        if model.vault?.itemCreation == .available {
                            initialSubmissionAttempt = nil
                        }
                    }
                }
            } message: {
                Text(L10n("vault.save_check.reset_message"))
            }
        }
        .interactiveDismissDisabled(hasUnsavedInput)
        .onChange(of: needsPasswordProof) { _, needed in
            if !needed { passwordProof = "" }
        }
        .onAppear {
            if let initialOTPAuth, model.pendingOTPAuthPayload?.rawValue == initialOTPAuth.rawValue {
                model.pendingOTPAuthPayload = nil
            } else {
                applyPendingOTPAuthPayloadIfEligible()
            }
        }
        .onChange(of: model.pendingOTPAuthPayload) { _, _ in
            applyPendingOTPAuthPayloadIfEligible()
        }
        .onChange(of: saving) { _, isSaving in
            if !isSaving {
                applyPendingOTPAuthPayloadIfEligible()
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.editorMinWidth,
            idealWidth: ClavigerMetrics.Sheet.editorIdealWidth,
            minHeight: ClavigerMetrics.Sheet.editorMinHeight,
            idealHeight: ClavigerMetrics.Sheet.editorIdealHeight
        )
    }

    private func applyPendingOTPAuthPayloadIfEligible() {
        guard let payload = model.pendingOTPAuthPayload,
              !saving,
              !discardingAttachment,
              !unconfirmedAttachmentDrop,
              createdItemID == nil,
              initialSubmissionAttempt == nil,
              model.vault?.itemCreation == .available else { return }
        kind = .login
        totp = payload.rawValue
        if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            name = payload.suggestedName
        }
        if username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, let account = payload.account {
            username = account
        }
        model.pendingOTPAuthPayload = nil
    }

    private func save() {
        guard canSave else { return }
        saving = true
        let details: NewItemDetails?
        switch kind {
        case .login:
            let primaryWebsite = MultiVaultWorkspace.normalizedLoginCreationURIs(uris, primaryWebsite: "").primaryWebsite
            let hasTOTP = !totp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            details = .login(.init(username: username, password: password, website: primaryWebsite, hasTOTP: hasTOTP))
        case .card:
            details = .personal(.init(kind: .card, fields: cardFields))
        case .identity:
            details = .personal(.init(kind: .identity, fields: identityFields))
        case .note, .sshKey:
            details = nil
        }
        let mergedFields = VaultTagParser.mergingTags(tags, into: customFields)
        let activeProof = needsPasswordProof ? passwordProof : ""
        let currentForm = CreatedItemFormState(
            kind: kind,
            name: name,
            notes: notes,
            username: username,
            password: password,
            totp: totp,
            uris: uris,
            cardFields: cardFields,
            identityFields: identityFields,
            sshPrivateKey: sshPrivateKey,
            sshPublicKey: sshPublicKey,
            sshFingerprint: sshFingerprint,
            customFields: mergedFields,
            folderID: folderID,
            favorite: favorite,
            reprompt: reprompt
        )
        let previousAttempt = createdItemID == nil ? initialSubmissionAttempt : nil
        let candidateAttempt: CreatedItemDraftSnapshot?
        if createdItemID == nil && kind != .sshKey && initialSubmissionAttempt == nil && model.vault?.itemCreation == .available {
            candidateAttempt = VaultModel.draftSnapshot(
                name: name,
                notes: notes,
                details: details,
                totp: kind == .login ? totp : nil,
                uris: kind == .login ? uris : [],
                customFields: mergedFields,
                folderID: folderID,
                favorite: favorite,
                reprompt: reprompt,
                pendingAttachments: pendingAttachments
            )
        } else {
            candidateAttempt = nil
        }
        Task {
            defer { saving = false }
            let outcome: ItemCreationOutcome
            if let existingID = createdItemID, let baseline = createdBaseline {
                outcome = await model.completeCreatedItem(
                    id: existingID,
                    currentForm: currentForm,
                    baseline: baseline,
                    needsSecondaryEdits: needsSecondaryEdits,
                    needsSyncRefresh: needsSyncRefresh,
                    pendingAttachments: pendingAttachments,
                    journaledAttachmentURL: journaledAttachmentURL,
                    passwordProof: activeProof
                )
            } else if kind == .sshKey {
                outcome = await model.createSSHKeyItem(
                    name: name,
                    privateKey: sshPrivateKey,
                    publicKey: sshPublicKey,
                    fingerprint: sshFingerprint,
                    notes: notes,
                    customFields: mergedFields,
                    folderID: folderID,
                    favorite: favorite,
                    reprompt: reprompt,
                    pendingAttachments: pendingAttachments,
                    passwordProof: activeProof
                )
            } else {
                outcome = await model.createItem(
                    name: name, notes: notes, details: details,
                    totp: kind == .login ? totp : nil,
                    uris: kind == .login ? uris : [],
                    customFields: mergedFields,
                    folderID: folderID, favorite: favorite, reprompt: reprompt,
                    pendingAttachments: pendingAttachments,
                    passwordProof: activeProof,
                    previousAttempt: previousAttempt
                )
            }
            switch outcome {
            case .completed(let savedID):
                initialSubmissionAttempt = nil
                if let savedID { model.selectCreatedPrimaryItem(savedID) }
                dismiss()
            case .partialFailure(let itemID, let remainingAttachments, let nextJournalURL, let proofRequired, let nextNeedsSecondary, let nextNeedsSyncRefresh, let nextBaseline):
                initialSubmissionAttempt = nil
                kind = nextBaseline.kind
                createdItemID = itemID
                createdBaseline = nextBaseline
                needsSecondaryEdits = nextNeedsSecondary
                needsSyncRefresh = nextNeedsSyncRefresh
                pendingAttachments = remainingAttachments
                journaledAttachmentURL = nextJournalURL
                if proofRequired { saveProofRequested = true }
                passwordProof = ""
            case .unconfirmedAttachmentsBlocked:
                initialSubmissionAttempt = nil
                unconfirmedAttachmentDrop = true
            case .failed:
                if kind != .sshKey {
                    if model.vault?.itemCreation == .uncertain {
                        initialSubmissionAttempt = previousAttempt ?? candidateAttempt
                    } else {
                        initialSubmissionAttempt = nil
                    }
                }
            }
        }
    }
}

private struct EditItemSheet: View {
    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    let itemID: UUID
    let vaultID: UUID?
    @State private var draft: ItemEditDraft?
    @State private var name = ""
    @State private var username = ""
    @State private var password = ""
    @State private var totp = ""
    @State private var uris: [EditableURI] = []
    @State private var cardFields: [String: String] = [:]
    @State private var identityFields: [String: String] = [:]
    @State private var sshPrivateKey = ""
    @State private var sshPublicKey = ""
    @State private var sshFingerprint = ""
    @State private var tags: [String] = []
    @State private var revealedSecrets: Set<String> = []
    @State private var customFields: [EditableCustomField] = []
    @State private var reprompt = false
    @State private var notes = ""
    @State private var passwordProof = ""
    @State private var unlockProof = ""
    @State private var needsUnlockProof = false
    @State private var saveProofRequested = false
    @State private var folderID: UUID?
    @State private var favorite = false
    @State private var errorMessage: String?
    @State private var saving = false
    @State private var savedSuccessfully = false
    @State private var confirmDiscard = false
    @State private var loadTask: Task<Void, Never>?
    @State private var loadingDraft = false
    @State private var isDismissed = false

    private var pendingChanges: [ItemEdit] {
        guard let draft else { return [] }
        var changes = [ItemEdit]()
        if CreatedItemEditPlanner.bytesDiffer(name, draft.name) {
            changes.append(.name(name))
        }
        switch draft.kind {
        case .login:
            if CreatedItemEditPlanner.bytesDiffer(username, draft.username ?? "") {
                changes.append(.username(username))
            }
            if CreatedItemEditPlanner.bytesDiffer(password, draft.password ?? ""), !password.isEmpty {
                changes.append(.password(password))
            }
            let trimmedTOTP = totp.trimmingCharacters(in: .whitespacesAndNewlines)
            if CreatedItemEditPlanner.bytesDiffer(trimmedTOTP, draft.totp ?? "") {
                changes.append(trimmedTOTP.isEmpty ? .clearTotp : .totp(trimmedTOTP))
            }
            let normalizedURIs = uris.compactMap { entry -> EditableURI? in
                let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : EditableURI(id: entry.id, uri: trimmed, match: entry.match)
            }
            if normalizedURIs.count != draft.uris.count
                || zip(normalizedURIs, draft.uris).contains(where: {
                    CreatedItemEditPlanner.bytesDiffer($0.uri, $1.uri) || $0.match != $1.match
                }) {
                changes.append(.uris(normalizedURIs))
            }
        case .card:
            for spec in ItemFormSpecs.cardFields {
                let current = cardFields[spec.key] ?? ""
                let original = draft.cardFields[spec.key] ?? ""
                if current != original {
                    changes.append(.cardField(spec.key, current))
                }
            }
        case .identity:
            let allIdentityKeys = ItemFormSpecs.identityPrimary.map(\.key) + ItemFormSpecs.identityAddress.map(\.key)
            for key in allIdentityKeys {
                let current = identityFields[key] ?? ""
                let original = draft.identityFields[key] ?? ""
                if current != original {
                    changes.append(.identityField(key, current))
                }
            }
        case .sshKey:
            if sshPrivateKey != (draft.sshFields["privateKey"] ?? "") {
                changes.append(.sshField("privateKey", sshPrivateKey))
            }
            if sshPublicKey != (draft.sshFields["publicKey"] ?? "") {
                changes.append(.sshField("publicKey", sshPublicKey))
            }
            if sshFingerprint != (draft.sshFields["keyFingerprint"] ?? "") {
                changes.append(.sshField("keyFingerprint", sshFingerprint))
            }
        case .note:
            break
        }
        let originalNotes = draft.notes ?? ""
        if notes != originalNotes {
            changes.append(notes.isEmpty ? .clearNotes : .notes(notes))
        }
        let mergedFields = VaultTagParser.mergingTags(tags, into: customFields)
        if mergedFields != draft.customFields {
            changes.append(.customFields(mergedFields))
        }
        if reprompt != draft.reprompt {
            changes.append(.reprompt(reprompt))
        }
        if let meta = draft.metadata {
            if folderID != meta.folderID {
                changes.append(.folder(folderID))
            }
            if favorite != meta.favorite {
                changes.append(.favorite(favorite))
            }
        }
        return changes
    }

    private var passwordChanged: Bool {
        guard let draft, draft.kind == .login else { return false }
        return CreatedItemEditPlanner.bytesDiffer(password, draft.password ?? "") && !password.isEmpty
    }

    private var needsPasswordProof: Bool {
        saveProofRequested || (passwordChanged && draft?.passwordChangeNeedsProof == true)
    }

    private func binding(for dict: Binding<[String: String]>, key: String) -> Binding<String> {
        Binding(
            get: { dict.wrappedValue[key] ?? "" },
            set: { dict.wrappedValue[key] = $0 }
        )
    }

    var body: some View {
        NavigationStack {
            Form {
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.circle")
                            .foregroundStyle(.red)
                    }
                }
                if let draft {
                    Section(L10n("item.section.item")) {
                        TextField(L10n("common.name"), text: $name)
                        if let meta = draft.metadata {
                            Picker(L10n("editor.folder"), selection: $folderID) {
                                Text(L10n("editor.no_folder")).tag(nil as UUID?)
                                ForEach(meta.folders) { folder in
                                    Text(folder.name).tag(Optional(folder.id))
                                }
                            }
                            Toggle(L10n("item.badge.favorite"), isOn: $favorite)
                        }
                        Toggle(L10n("item.reprompt.toggle"), isOn: $reprompt)
                    }

                    switch draft.kind {
                    case .login:
                        Section(L10n("item.section.credentials")) {
                            TextField(L10n("item.field.username"), text: $username)
                            LoginPasswordInputGroup(password: $password)
                            OTPFieldEditor(totp: $totp)
                        }
                        WebsiteURIsSection(uris: $uris)

                    case .card:
                        Section(L10n("item.section.card_details")) {
                            ForEach(ItemFormSpecs.cardFields, id: \.key) { spec in
                                if spec.secret {
                                    secretEditRow(label: spec.label, key: "card.\(spec.key)",
                                                  text: binding(for: $cardFields, key: spec.key))
                                } else {
                                    TextField(spec.label, text: binding(for: $cardFields, key: spec.key))
                                }
                            }
                        }

                    case .identity:
                        Section(L10n("item.kind.identity")) {
                            ForEach(ItemFormSpecs.identityPrimary, id: \.key) { spec in
                                if spec.secret {
                                    secretEditRow(label: spec.label, key: "identity.\(spec.key)",
                                                  text: binding(for: $identityFields, key: spec.key))
                                } else {
                                    TextField(spec.label, text: binding(for: $identityFields, key: spec.key))
                                }
                            }
                        }
                        Section(L10n("item.section.address")) {
                            ForEach(ItemFormSpecs.identityAddress, id: \.key) { spec in
                                TextField(spec.label, text: binding(for: $identityFields, key: spec.key))
                            }
                        }

                    case .sshKey:
                        SSHKeyEditorSection(
                            privateKey: $sshPrivateKey,
                            publicKey: $sshPublicKey,
                            fingerprint: $sshFingerprint,
                            itemName: name
                        )

                    case .note:
                        EmptyView()
                    }

                    Section(L10n("nav.tags")) {
                        TagPillEditor(tags: $tags, suggestions: model.allWorkspaceTags.map(\.tag))
                    }

                    Section(L10n("item.field.notes")) {
                        TextField(L10n("item.field.notes"), text: $notes, axis: .vertical)
                            .lineLimit(ClavigerMetrics.Control.notesMinLines...ClavigerMetrics.Control.notesMaxLines)
                    }

                    CustomFieldsEditorSection(kind: draft.kind, customFields: $customFields)

                    if let detail = model.detail,
                       detail.summary.workspaceKey == WorkspaceItemRef(vaultID: vaultID, itemID: itemID) {
                        Section(L10n("item.section.attachments")) {
                            AttachmentDownloads(detail: detail, model: model) {
                                await model.refreshItemEdit(draft.id)
                            }
                        }
                    }
                    if needsPasswordProof {
                        Section(L10n("editor.verify_master_password")) {
                            SecureField(L10n("auth.master_password_title"), text: $passwordProof)
                        }
                    }
                } else if needsUnlockProof {
                    Section(L10n("editor.verify_master_password")) {
                        SecureField(L10n("auth.master_password_title"), text: $unlockProof)
                            .disabled(loadingDraft)
                            .onSubmit {
                                guard !unlockProof.isEmpty else { return }
                                startLoadDraft(proof: unlockProof)
                            }
                        Button(L10n("editor.unlock_for_editing")) {
                            startLoadDraft(proof: unlockProof)
                        }
                        .disabled(unlockProof.isEmpty || loadingDraft)
                    }
                } else if errorMessage == nil {
                    Section {
                        ProgressView(L10n("editor.loading_item"))
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel")) {
                        if !pendingChanges.isEmpty {
                            confirmDiscard = true
                        } else {
                            if let draft { model.cancelItemEdit(draft.id) }
                            dismiss()
                        }
                    }
                    .disabled(saving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n("common.save"), action: save)
                        .disabled(draft == nil || pendingChanges.isEmpty ||
                                  name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
                                  (needsPasswordProof && passwordProof.isEmpty) || saving)
                }
            }
            .alert(L10n("common.discard_changes.title"), isPresented: $confirmDiscard) {
                Button(L10n("common.discard_changes.confirm"), role: .destructive) {
                    if let draft { model.cancelItemEdit(draft.id) }
                    dismiss()
                }
                Button(L10n("common.discard_changes.keep"), role: .cancel) {}
            }
        }
        .interactiveDismissDisabled(!pendingChanges.isEmpty)
        .frame(
            minWidth: ClavigerMetrics.Sheet.editorMinWidth,
            idealWidth: ClavigerMetrics.Sheet.editorIdealWidth,
            minHeight: ClavigerMetrics.Sheet.editorMinHeight,
            idealHeight: ClavigerMetrics.Sheet.editorIdealHeight
        )
        .onAppear {
            isDismissed = false
            startLoadDraft(proof: nil)
        }
        .onDisappear {
            isDismissed = true
            loadTask?.cancel()
            loadTask = nil
            if let draft, !savedSuccessfully {
                model.cancelItemEdit(draft.id)
            }
        }
    }

    private func startLoadDraft(proof: String?) {
        guard !loadingDraft else { return }
        loadingDraft = true
        loadTask = Task { await loadDraft(proof: proof) }
    }

    private func loadDraft(proof: String?) async {
        defer { loadingDraft = false }
        errorMessage = nil
        do {
            let loaded = try await model.prepareItemEdit(itemID, vaultID: vaultID, useExplicitVaultID: true, password: proof)
            if Task.isCancelled || isDismissed {
                model.cancelItemEdit(loaded.id)
                return
            }
            needsUnlockProof = false
            unlockProof = ""
            draft = loaded
            name = loaded.name
            username = loaded.username ?? ""
            password = loaded.password ?? ""
            totp = loaded.totp ?? ""
            uris = loaded.uris
            cardFields = loaded.cardFields
            identityFields = loaded.identityFields
            sshPrivateKey = loaded.sshFields["privateKey"] ?? ""
            sshPublicKey = loaded.sshFields["publicKey"] ?? ""
            sshFingerprint = loaded.sshFields["keyFingerprint"] ?? ""
            tags = VaultTagParser.extractTags(from: loaded.customFields)
            customFields = VaultTagParser.nonTagFields(from: loaded.customFields)
            reprompt = loaded.reprompt
            notes = loaded.notes ?? ""
            folderID = loaded.metadata?.folderID
            favorite = loaded.metadata?.favorite ?? false
        } catch is CancellationError {
            return
        } catch PilotError.wrongPassword {
            guard !Task.isCancelled, !isDismissed else { return }
            needsUnlockProof = true
            if proof != nil {
                errorMessage = PilotError.wrongPassword.errorDescription
            }
        } catch {
            guard !Task.isCancelled, !isDismissed else { return }
            errorMessage = (error as? PilotError)?.errorDescription ?? L10n("editor.open_failed")
        }
    }

    @ViewBuilder
    private func secretEditRow(label: String, key: String, text: Binding<String>) -> some View {
        let shown = revealedSecrets.contains(key)
        HStack(spacing: ClavigerMetrics.Spacing.tight) {
            if shown {
                TextField(label, text: text)
                    .font(.body.monospaced())
            } else {
                SecureField(label, text: text)
            }
            ClavigerIconButton(
                title: shown ? L10n("item.action.hide_field_fmt", label) : L10n("item.action.show_field_fmt", label),
                systemName: shown ? "eye.slash" : "eye",
                helpText: shown ? L10n("item.action.hide_field_fmt", label) : L10n("item.action.show_field_fmt", label),
                isEmphasized: shown
            ) {
                if shown { revealedSecrets.remove(key) } else { revealedSecrets.insert(key) }
            }
        }
    }

    private func save() {
        let changes = pendingChanges
        guard let draft, !changes.isEmpty, !saving else { return }
        saving = true
        errorMessage = nil
        let proof = needsPasswordProof ? passwordProof : nil
        Task {
            defer { saving = false }
            do {
                try await model.saveItemEdits(draft, changes: changes, passwordProof: proof)
                savedSuccessfully = true
                dismiss()
            } catch {
                if (error as? PilotError) == .wrongPassword {
                    saveProofRequested = true
                    passwordProof = ""
                }
                errorMessage = (error as? PilotError)?.errorDescription ?? L10n("editor.save_failed")
            }
        }
    }
}

struct VerificationView: View {
    @Environment(VaultModel.self) private var model
    var verification: VaultModel.Verification? = nil
    @State private var password = ""
    @State private var submitted = false
    @FocusState private var focused: Bool
    let verify: (String) -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField(L10n("auth.master_password_title"), text: $password)
                        .accessibilityIdentifier("reprompt-password")
                        .focused($focused)
                        .onSubmit(submit)
                        .disabled(submitted)
                } header: {
                    Text(L10n("editor.verify_master_password"))
                } footer: {
                    if let error = model.verificationError {
                        Label(error, systemImage: "exclamationmark.circle")
                            .foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.cancel"), action: model.cancelPrompt)
                        .disabled(submitted)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n("common.continue"), action: submit)
                        .disabled(password.isEmpty || submitted)
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.verificationMinHeight,
            idealHeight: ClavigerMetrics.Sheet.verificationIdealHeight
        )
        .onAppear { focused = true }
        .onChange(of: verification?.id) {
            submitted = false
            focused = true
        }
        .onChange(of: model.verificationError) {
            if model.verificationError != nil {
                submitted = false
                focused = true
            }
        }
    }

    private func submit() {
        guard !password.isEmpty, !submitted else { return }
        submitted = true
        let value = password
        verify(value)
    }
}

struct GeneratorView: View {
    private enum Kind: Hashable { case password, passphrase }

    @Environment(\.dismiss) private var dismiss
    @Bindable var model: VaultModel
    @State private var options = ClavigerPreferences.shared.passwordOptions
    @State private var passphrase = ClavigerPreferences.shared.passphraseOptions
    @State private var kind = Kind.password

    var body: some View {
        NavigationStack {
            Form {
                Section(L10n("generator.generated_value")) {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Text(model.generatedPassword.isEmpty ? emptyMessage : model.generatedPassword)
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .clavigerLTRData()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .accessibilityIdentifier("generated-password")
                        ClavigerIconButton(
                            title: L10n("generator.regenerate"),
                            systemName: "arrow.clockwise",
                            helpText: L10n("generator.regenerate"),
                            action: generate
                        )
                    }
                }
                Section(L10n("generator.options")) {
                    Picker(L10n("common.type"), selection: $kind) {
                        Text(L10n("item.field.password")).tag(Kind.password)
                        Text(L10n("editor.template.passphrase")).tag(Kind.passphrase)
                    }
                    .pickerStyle(.segmented)
                    if kind == .password {
                        Stepper(L10n("generator.length_fmt", options.length), value: $options.length, in: 8...128)
                        Toggle(L10n("generator.uppercase_letters"), isOn: $options.uppercase)
                        Toggle(L10n("generator.lowercase_letters"), isOn: $options.lowercase)
                        Toggle(L10n("generator.digits"), isOn: $options.digits)
                        Toggle(L10n("generator.symbols"), isOn: $options.symbols)
                    } else {
                        Stepper(L10n("generator.words_fmt", passphrase.words), value: $passphrase.words, in: PassphraseOptions.wordCounts)
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n("common.done")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n("common.copy")) { model.copyGenerated() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.generatedPassword.isEmpty)
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.generatorMinHeight,
            idealHeight: ClavigerMetrics.Sheet.generatorIdealHeight
        )
        .onAppear {
            #if CLAVIGER_FIXTURE_BUILD
            if model.fixtureEmptyGenerator { return }
            #endif
            generate()
        }
        .onChange(of: kind, generate)
        .onChange(of: passphrase.words, generate)
        .onChange(of: options.length, generate)
        .onChange(of: options.uppercase, generate)
        .onChange(of: options.lowercase, generate)
        .onChange(of: options.digits, generate)
        .onChange(of: options.symbols, generate)
    }

    private func generate() {
        guard model.phase == .open else { return }
        model.activity()
        model.generatedPassword = (try? (kind == .password ? options.generate() : passphrase.generate())) ?? ""
    }

    private var emptyMessage: String {
        #if CLAVIGER_FIXTURE_BUILD
        if model.fixtureEmptyGenerator {
            return L10n("generator.regenerate")
        }
        #endif
        return kind == .password ? L10n("generator.error.choose_group") : L10n("generator.error.passphrase_failed")
    }
}

private extension ToolbarContent {
    @ToolbarContentBuilder
    func hideSharedBackgroundIfAvailable() -> some ToolbarContent {
        if #available(macOS 26.0, *) {
            self.sharedBackgroundVisibility(.hidden)
        } else {
            self
        }
    }
}

extension ItemKind {
    var symbol: String {
        switch self {
        case .login: "key"
        case .note: "note.text"
        case .card: "creditcard"
        case .identity: "person.crop.rectangle"
        case .sshKey: "terminal"
        }
    }
}

private struct VaultCopyToastView: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    let message: String

    var body: some View {
        HStack(spacing: ClavigerMetrics.Spacing.sm) {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.secondary)
            Text(message)
                .font(.callout)
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .padding(.horizontal, ClavigerMetrics.HUD.paddingH)
        .padding(.vertical, ClavigerMetrics.HUD.paddingV)
        .background {
            if reduceTransparency {
                Capsule(style: .continuous)
                    .fill(Color(nsColor: .windowBackgroundColor))
            } else {
                Capsule(style: .continuous)
                    .fill(.regularMaterial)
            }
        }
        .overlay(
            Capsule(style: .continuous)
                .strokeBorder(Color.primary.opacity(ClavigerMetrics.Opacity.panelBorder), lineWidth: ClavigerMetrics.Stroke.hairline)
        )
        .shadow(
            color: Color.black.opacity(ClavigerMetrics.HUD.shadowOpacity),
            radius: ClavigerMetrics.HUD.shadowRadius,
            y: ClavigerMetrics.HUD.shadowOffsetY
        )
        .accessibilityLabel(message)
    }
}

#if CLAVIGER_FIXTURE_BUILD
private struct FixtureSyncConflictSheet: View {
    let model: VaultModel
    private let conflict = FaberRoute.SyntheticVault.conflict

    var body: some View {
        NavigationStack {
            Group {
                if model.fixtureSyncConflictEmpty {
                    ContentUnavailableView(
                        "No Sync Conflicts",
                        systemImage: "checkmark.circle",
                        description: Text("Local and remote vault revisions are in sync.")
                    )
                } else {
                    Form {
                        Section("Conflicting Item") {
                            LabeledContent("Item", value: conflict.itemName)
                            LabeledContent("Fields", value: conflict.fieldLabel)
                        }
                        Section("Local Revision") {
                            Text(conflict.localRevision)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(conflict.localSummary)
                                .font(.headline)
                            Text(conflict.localValue)
                                .foregroundStyle(.secondary)
                        }
                        Section("Remote Revision") {
                            Text(conflict.remoteRevision)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(conflict.remoteSummary)
                                .font(.headline)
                            Text(conflict.remoteValue)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .formStyle(.grouped)
                }
            }
            .navigationTitle("Sync Conflict")
            .toolbar {
                if model.fixtureSyncConflictEmpty {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") {
                            model.fixtureSyncConflictOpen = false
                        }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Use Remote") {
                            model.fixtureSyncConflictOpen = false
                        }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Keep Local") {
                            model.resolveFixtureSyncConflictKeepLocal()
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("conflict-keep-local-button")
                    }
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.generatorMinHeight,
            idealHeight: ClavigerMetrics.Sheet.generatorIdealHeight
        )
    }
}

private struct FixtureAutoFillSheet: View {
    let model: VaultModel

    var body: some View {
        NavigationStack {
            Group {
                if model.fixtureAutoFillLocked {
                    ContentUnavailableView(
                        "Vault Locked",
                        systemImage: "lock.fill",
                        description: Text("Unlock Claviger to browse matching AutoFill credentials and passkeys.")
                    )
                } else if model.fixtureAutoFillEmpty {
                    ContentUnavailableView(
                        "No Matching Credentials",
                        systemImage: "key.slash",
                        description: Text("No saved logins or passkeys match this site.")
                    )
                } else {
                    List(FaberRoute.SyntheticVault.autofillCandidates) { candidate in
                        HStack(spacing: ClavigerMetrics.Spacing.md) {
                            Image(systemName: candidate.hasPasskey ? "person.badge.key.fill" : "key.fill")
                                .foregroundStyle(Color.accentColor)
                            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                                Text(candidate.title)
                                    .font(.headline)
                                Text("\(candidate.username) · \(candidate.domain)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if candidate.hasTOTP {
                                Text("OTP")
                                    .font(ClavigerMetrics.Typography.captionCompactMedium)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("AutoFill & Passkeys")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") {
                        model.fixtureAutoFillOpen = false
                    }
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.generatorMinHeight,
            idealHeight: ClavigerMetrics.Sheet.generatorIdealHeight
        )
    }
}
#endif

private struct BulkMoveRepromptSheet: View {
    let count: Int
    let isRemove: Bool
    @Binding var password: String
    let errorText: String?
    let submitting: Bool
    let onCancel: () -> Void
    let onConfirm: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.md) {
            Text(isRemove ? L10n("bulk.remove_from_folder") : L10n("bulk.move_to_folder"))
                .font(.headline)
            Text(L10n("item.reprompt.banner"))
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Text(L10n("bulk.selected_count_fmt", count))
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()
            SecureField(L10n("auth.enter_master_password"), text: $password)
                .textFieldStyle(.roundedBorder)
                .disabled(submitting)
                .onSubmit {
                    if !password.isEmpty && !submitting {
                        onConfirm()
                    }
                }
            if let errorText, !errorText.isEmpty {
                Text(errorText)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            Spacer(minLength: ClavigerMetrics.Spacing.xs)
            HStack {
                Spacer()
                Button(L10n("common.cancel"), role: .cancel, action: onCancel)
                    .disabled(submitting)
                Button(isRemove ? L10n("bulk.remove_from_folder") : L10n("bulk.move_to_folder"), action: onConfirm)
                    .buttonStyle(.borderedProminent)
                    .disabled(password.isEmpty || submitting)
            }
        }
        .padding(ClavigerMetrics.Spacing.lg)
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.compactMinHeight,
            idealHeight: ClavigerMetrics.Sheet.compactIdealHeight
        )
    }
}
