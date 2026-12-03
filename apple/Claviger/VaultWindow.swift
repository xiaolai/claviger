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
    case vaultHealth
    case archive
    case trash
    case settings
}

private struct LifecycleTarget: Identifiable {
    let id: UUID
    let action: ItemLifecycleAction
}

struct VaultWindow: View {
    @Bindable var model: VaultModel
    @State private var sidebar: SidebarDestination = .all
    @State private var settingsCategory: SettingsCategory = .general
    @State private var search = ""
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var localMode = false
    @State private var localCreating = false
    @State private var selectedLocalURL: URL?
    @State private var selectedKeyfileURL: URL?
    @State private var showPassword = false
    @State private var authenticator = ""
    @State private var pinEntry = ""
    @State private var selectedInactive: UUID?
    @State private var lifecycleTarget: LifecycleTarget?
    @State private var permanentDeleteTarget: InactiveVaultItem?
    @State private var confirmEmptyTrash = false
    @State private var didAutoTriggerTouchID = false
    @State private var syncStatusPopover = false
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @FocusState private var passwordFocused: Bool

    var body: some View {
        Group {
            switch model.phase {
            case .starting:
                ProgressView("Loading vault…")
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
            } else {
                sidebar = .all
                search = ""
                selectedInactive = nil
                lifecycleTarget = nil
                model.generatorOpen = false
                model.newItemOpen = false
                model.editItemOpen = false
                model.archiveItemTarget = nil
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
        .onChange(of: model.archiveItemTarget) {
            if let id = model.archiveItemTarget {
                lifecycleTarget = LifecycleTarget(id: id, action: .archive)
                model.archiveItemTarget = nil
            }
        }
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
        .sheet(isPresented: $model.newItemOpen) {
            NewItemSheet(model: model)
        }
        .sheet(isPresented: $model.editItemOpen) {
            if let selection = model.selection {
                EditItemSheet(model: model, itemID: selection)
            }
        }
        .sheet(item: $lifecycleTarget) { target in
            LifecycleItemSheet(model: model, itemID: target.id, action: target.action)
        }
        .confirmationDialog(
            "Delete \"\(permanentDeleteTarget?.name ?? "")\" Permanently?",
            isPresented: Binding(
                get: { permanentDeleteTarget != nil },
                set: { if !$0 { permanentDeleteTarget = nil } }
            )
        ) {
            Button("Delete Permanently", role: .destructive) {
                if let item = permanentDeleteTarget {
                    model.permanentDelete(item.id)
                    if selectedInactive == item.id { selectedInactive = nil }
                }
                permanentDeleteTarget = nil
            }
            Button("Cancel", role: .cancel) { permanentDeleteTarget = nil }
        } message: {
            Text("This item will be permanently deleted from your vault and cannot be recovered.")
        }
        .confirmationDialog("Empty Trash?", isPresented: $confirmEmptyTrash) {
            let totalTrashCount = (model.vault?.inactive ?? []).filter { $0.state == .trash }.count
            Button("Empty Trash (\(totalTrashCount))", role: .destructive) {
                model.emptyTrash()
                selectedInactive = nil
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All \( (model.vault?.inactive ?? []).filter { $0.state == .trash }.count ) items in the Trash will be permanently deleted and cannot be recovered.")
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
            Text(online ? (isLocalFlow ? "Local vault file" : "Sign in to your vault") : "Unlock your vault")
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
                Picker("Mode", selection: $localMode) {
                    Text("Server").tag(false)
                    Text("Local File").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.md) {
                if isLocalFlow {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Button("Create New Vault…", systemImage: "doc.badge.plus") {
                            chooseLocalVaultToCreate()
                        }
                        Button("Open Existing Vault…", systemImage: "folder") {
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
                        Button("Use Keyfile…", systemImage: "key.horizontal") {
                            chooseKeyfileToOpen()
                        }
                        if isLocalFlow && localCreating {
                            Button("Generate Keyfile…", systemImage: "key.badge.plus") {
                                chooseKeyfileToGenerate()
                            }
                        }
                        if let kf = selectedKeyfileURL {
                            Label(kf.lastPathComponent, systemImage: "checkmark.shield")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button("Remove Keyfile", systemImage: "xmark.circle.fill") {
                                selectedKeyfileURL = nil
                            }
                            .clavigerIconAction()
                        }
                    }
                } else if online && model.phase == .signedOut {
                    TextField("Server address", text: $model.server, prompt: Text(verbatim: "https://claviger.pro"))
                        .accessibilityIdentifier("server-address")
                    TextField("Email address", text: $model.email)
                        .accessibilityIdentifier("email-address")
                }
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    if showPassword {
                        TextField("Master password", text: $password)
                            .accessibilityIdentifier("master-password")
                            .focused($passwordFocused)
                            .onSubmit { submit(online: online) }
                    } else {
                        SecureField("Master password", text: $password)
                            .accessibilityIdentifier("master-password")
                            .focused($passwordFocused)
                            .onSubmit { submit(online: online) }
                    }
                    Button(showPassword ? "Hide master password" : "Show master password",
                           systemImage: showPassword ? "eye.slash" : "eye") {
                        showPassword.toggle()
                        passwordFocused = true
                    }
                    .buttonStyle(.borderless)
                    .labelStyle(.iconOnly)
                    .help(showPassword ? "Hide master password" : "Show master password")
                    .accessibilityLabel(showPassword ? "Hide master password" : "Show master password")
                }
                if isLocalFlow && localCreating {
                    SecureField("Confirm master password", text: $confirmPassword)
                        .onSubmit { submit(online: online) }
                }
                if !isLocalFlow && online && model.showAuthenticator {
                    TextField("Authenticator code", text: $authenticator)
                        .accessibilityIdentifier("authenticator-code")
                        .onSubmit { submit(online: online) }
                }
                if !isLocalFlow && online {
                    Toggle("Keep an encrypted vault for offline unlock", isOn: $model.rememberOffline)
                    if !model.showAuthenticator {
                        Button("Use an authenticator code") { model.showAuthenticator = true }
                            .buttonStyle(.link)
                    }
                }
            }
            .controlSize(.large)
            if !online && model.pinEnrolled {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    SecureField("Enter \(model.pinLength.rawValue)-digit PIN", text: $pinEntry)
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
                    Button("Unlock with PIN") {
                        let code = pinEntry
                        pinEntry = ""
                        model.unlockWithPIN(code)
                    }
                    .accessibilityIdentifier("unlock-pin-button")
                    .disabled(model.pending || !PINUnlockCrypto.isValidPIN(pinEntry, length: model.pinLength))
                }
                .controlSize(.large)
            }
            if !online && model.touchIDEnrolled {
                Button("Unlock with Touch ID", systemImage: "touchid", action: model.unlockWithTouchID)
                    .controlSize(.large)
                    .accessibilityIdentifier("unlock-touch-id")
                    .disabled(model.pending)
            }
            if let alert = model.alert { message(alert) }
            HStack {
                let primaryLabel = isLocalFlow ? (localCreating ? "Create Vault" : "Open Vault") : (online ? "Sign In" : "Unlock")
                let localDisabled = isLocalFlow && (selectedLocalURL == nil || (localCreating && password != confirmPassword))
                Button(primaryLabel) { submit(online: online) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.pending || password.isEmpty || localDisabled)
                if model.pending { ProgressView().controlSize(.small) }
                Spacer()
                if model.phase == .locked {
                    if !model.isLocalVault {
                        Button(online ? "Unlock offline" : "Sign in online") {
                            model.showOnlineSignIn.toggle()
                            model.alert = nil
                        }
                        .disabled(model.pending || model.server.isEmpty)
                    }
                    Button(model.isLocalVault ? "Close Vault" : "Sign Out") { model.signOut() }
                        .disabled(model.pending)
                }
            }
            Text(ClavigerBuildInfo.displayString)
                .font(.caption)
                .foregroundStyle(.tertiary)
                .padding(.top, ClavigerMetrics.Spacing.xs)
            .controlSize(.large)
        }
        .frame(maxWidth: ClavigerMetrics.Sheet.authFormMaxWidth)
        .padding(ClavigerMetrics.Spacing.xxl)
        .background(TitlebarChromeConfigurator(transparent: true))
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Text("Claviger")
                    .font(.headline.bold())
                    .foregroundStyle(.primary)
            }
            .hideSharedBackgroundIfAvailable()
        }
        .toolbarBackground(.hidden, for: .windowToolbar)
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
        guard model.phase == .locked, !online, model.touchIDEnrolled, !model.pending, !didAutoTriggerTouchID else { return }
        #if os(macOS)
        guard NSApp.isActive, NSApp.keyWindow != nil else { return }
        #endif
        didAutoTriggerTouchID = true
        model.unlockWithTouchID()
    }

    private var favoritesCount: Int {
        (model.vault?.items ?? []).filter(\.favorite).count
    }

    private var archivedCount: Int {
        (model.vault?.inactive ?? []).filter { $0.state == .archived }.count
    }

    private var trashCount: Int {
        (model.vault?.inactive ?? []).filter { $0.state == .trash }.count
    }

    private var filteredItems: [ItemSummary] {
        let all = model.vault?.items ?? []
        let scoped: [ItemSummary]
        switch sidebar {
        case .all:
            scoped = all
        case .favorites:
            scoped = all.filter(\.favorite)
        case .kind(let kind):
            scoped = all.filter { $0.kind == kind }
        case .folder(let folderID):
            scoped = all.filter { $0.folderID == folderID }
        case .collection(let collectionID):
            scoped = all.filter { $0.collectionIDs.contains(collectionID) }
        case .vaultHealth, .archive, .trash, .settings:
            scoped = []
        }
        return ItemSummary.matching(search, in: scoped)
    }

    private var inactiveItems: [InactiveVaultItem] {
        let state: ItemLifecycleState
        switch sidebar {
        case .archive: state = .archived
        case .trash: state = .trash
        default: return []
        }
        let items = (model.vault?.inactive ?? []).filter { $0.state == state }
        let needle = search.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { return items }
        return items.filter { $0.name.localizedStandardContains(needle) || $0.kind.label.localizedStandardContains(needle) }
    }

    private var selectedInactiveItem: InactiveVaultItem? {
        guard let selectedInactive else { return nil }
        return inactiveItems.first(where: { $0.id == selectedInactive })
    }

    private var vaultPane: some View {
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
        .searchable(text: $search, isPresented: $model.searchPresented, placement: .toolbar, prompt: "Search vault")
        .background(TitlebarChromeConfigurator(transparent: false))
        .onChange(of: model.quickAccessOpenItemRequest?.token) {
            guard let request = model.quickAccessOpenItemRequest else { return }
            sidebar = .all
            search = ""
            model.select(request.itemID)
        }
        .onChange(of: search) {
            model.activity()
            if let selection = model.selection, sidebar != .vaultHealth,
               !filteredItems.contains(where: { $0.id == selection }) {
                model.select(nil)
            }
        }
        .onChange(of: model.selection) { _, newID in
            model.syncSelection(newID)
        }
        .onChange(of: model.openSettingsRequest) {
            if model.phase == .open {
                sidebar = .settings
            }
        }
        .onChange(of: sidebar) {
            model.activity()
            selectedInactive = nil
            if sidebar == .archive || sidebar == .trash || sidebar == .settings {
                model.select(nil)
            } else if sidebar != .vaultHealth, let selection = model.selection,
                      !filteredItems.contains(where: { $0.id == selection }) {
                model.select(nil)
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button("New Item", systemImage: "plus") {
                    model.activity()
                    model.newItemOpen = true
                }
                .labelStyle(.iconOnly)
                .help("New Item (⌘N)")
                .accessibilityLabel("New Item")
                .disabled(model.pending || model.vault?.itemCreation != .available)

                Button("Sync", systemImage: "arrow.clockwise", action: model.sync)
                    .labelStyle(.iconOnly)
                    .help("Sync Vault (⌘R)")
                    .accessibilityLabel("Sync Vault")
                    .disabled(model.pending)

                Button("Password Generator", systemImage: "dice") {
                    model.activity()
                    model.generatorOpen = true
                }
                .labelStyle(.iconOnly)
                .help("Password Generator (⌘G)")
                .accessibilityLabel("Password Generator")

                Button("Lock", systemImage: "lock", action: model.lock)
                    .labelStyle(.iconOnly)
                    .help("Lock Vault (⌘L)")
                    .accessibilityLabel("Lock Vault")
            }
        }
    }

    private var sidebarColumn: some View {
        List(selection: $sidebar) {
            Section("Library") {
                Label("All Items", systemImage: "tray.full")
                    .tag(SidebarDestination.all)
                Label("Favorites", systemImage: "star")
                    .badge(favoritesCount)
                    .tag(SidebarDestination.favorites)
                Label("Logins", systemImage: "key")
                    .tag(SidebarDestination.kind(.login))
                Label("Notes", systemImage: "note.text")
                    .tag(SidebarDestination.kind(.note))
                Label("Cards", systemImage: "creditcard")
                    .tag(SidebarDestination.kind(.card))
                Label("Identities", systemImage: "person.crop.rectangle")
                    .tag(SidebarDestination.kind(.identity))
            }

            if let folders = model.vault?.folders, !folders.isEmpty {
                Section("Folders") {
                    ForEach(folders) { folder in
                        Label(folder.name, systemImage: "folder")
                            .tag(SidebarDestination.folder(folder.id))
                    }
                }
            }

            if let collections = model.vault?.collections, !collections.isEmpty {
                Section("Collections") {
                    ForEach(collections) { collection in
                        Label(collection.name, systemImage: "rectangle.stack")
                            .tag(SidebarDestination.collection(collection.id))
                    }
                }
            }

            Section("Vault") {
                Label("Vault Health", systemImage: "checkmark.shield")
                    .badge(model.healthFindingsCount)
                    .tag(SidebarDestination.vaultHealth)
                Label("Archive", systemImage: "archivebox")
                    .badge(archivedCount)
                    .tag(SidebarDestination.archive)
                Label("Trash", systemImage: "trash")
                    .badge(trashCount)
                    .tag(SidebarDestination.trash)
            }

            Section {
                Label("Settings", systemImage: "gearshape")
                    .tag(SidebarDestination.settings)
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: ClavigerMetrics.Spacing.none) {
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
                                Text(vault.stale ? "Offline" : "Synced")
                                Text(vault.lastSync, format: .dateTime.month().day().hour().minute())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                        .help(vault.stale
                              ? (model.lastSyncError ?? "Unlocked from offline snapshot. Click Sync to connect.")
                              : "Last synced \(vault.lastSync.formatted(date: .abbreviated, time: .shortened))")
                        .popover(isPresented: $syncStatusPopover) {
                            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                                Label(vault.stale ? "Offline Snapshot" : "Connected & Synced",
                                      systemImage: vault.stale ? "clock.arrow.circlepath" : "checkmark.circle.fill")
                                    .font(.headline)
                                    .foregroundStyle(vault.stale ? Color.orange : Color.green)
                                if !model.server.isEmpty {
                                    Text(model.server)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Text("Last sync: \(vault.lastSync.formatted(date: .abbreviated, time: .shortened))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if vault.stale {
                                    Text(model.lastSyncError ?? "Unlocked offline. Sync to refresh and upload changes.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Button("Sync Now", systemImage: "arrow.clockwise") {
                                    syncStatusPopover = false
                                    model.sync()
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(model.pending)
                            }
                            .padding(ClavigerMetrics.Spacing.md)
                            .frame(width: ClavigerMetrics.Popover.syncStatusWidth,
                                   height: ClavigerMetrics.Popover.syncStatusHeight)
                        }
                        Spacer(minLength: ClavigerMetrics.Spacing.xs)
                        if vault.stale {
                            Button("Sync Now", systemImage: "arrow.clockwise", action: model.sync)
                                .buttonStyle(.borderless)
                                .labelStyle(.iconOnly)
                                .help("Sync Now (⌘R)")
                                .accessibilityLabel("Sync Now")
                                .disabled(model.pending)
                        }
                    }
                    .font(.caption)
                    if vault.unavailable > 0 {
                        Text("\(vault.unavailable) unavailable")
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

    @ViewBuilder
    private var listColumn: some View {
        listColumnContent
            .safeAreaInset(edge: .top, spacing: ClavigerMetrics.Spacing.none) {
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
            }
    }

    @ViewBuilder
    private var listColumnContent: some View {
        if sidebar == .archive || sidebar == .trash {
            if inactiveItems.isEmpty {
                ContentUnavailableView(
                    sidebar == .archive ? "No Archived Items" : "Trash Is Empty",
                    systemImage: sidebar == .archive ? "archivebox" : "trash"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                VStack(spacing: ClavigerMetrics.Spacing.none) {
                    if sidebar == .trash {
                        HStack {
                            Text("\(inactiveItems.count) item\(inactiveItems.count == 1 ? "" : "s") in Trash")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Empty Trash…", role: .destructive) {
                                confirmEmptyTrash = true
                            }
                            .buttonStyle(.borderless)
                            .font(.caption)
                            .disabled(model.pending)
                        }
                        .padding(.horizontal, ClavigerMetrics.Spacing.md)
                        .padding(.vertical, ClavigerMetrics.Spacing.sm)
                    }
                    List(selection: $selectedInactive) {
                        ForEach(inactiveItems) { item in
                            HStack(spacing: ClavigerMetrics.Spacing.md) {
                                ItemBadgeView(name: item.name, host: nil, kind: item.kind, size: ClavigerMetrics.Badge.row)
                                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                                    Text(item.name).lineLimit(1)
                                    Text(item.kind.label).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer(minLength: ClavigerMetrics.Spacing.xs)
                                if item.reprompt {
                                    Image(systemName: "lock.shield")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, ClavigerMetrics.Row.itemPaddingV)
                            .frame(minHeight: ClavigerMetrics.Row.itemMinHeight)
                            .tag(item.id)
                            .listRowSeparator(.hidden)
                            .listRowInsets(ClavigerMetrics.Row.listInsets)
                            .contextMenu {
                                inactiveContextMenu(for: item)
                            }
                        }
                    }
                    .listStyle(.inset)
                }
            }
        } else if sidebar == .vaultHealth {
            VaultHealthView(model: model, embedded: true) { id in
                model.select(id)
            }
        } else if sidebar == .settings {
            SettingsCategoryList(selection: $settingsCategory)
        } else if filteredItems.isEmpty {
            ContentUnavailableView(
                search.isEmpty ? "No Items" : "No Results",
                systemImage: search.isEmpty ? "lock.square.stack" : "magnifyingglass"
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            List(selection: $model.selection) {
                ForEach(filteredItems) { item in
                    ItemListRow(item: item, isSelected: model.selection == item.id)
                        .padding(.vertical, ClavigerMetrics.Row.itemPaddingV)
                        .frame(minHeight: ClavigerMetrics.Row.itemMinHeight)
                        .tag(item.id)
                        .listRowSeparator(.hidden)
                        .listRowInsets(ClavigerMetrics.Row.listInsets)
                        .contextMenu {
                            itemContextMenu(for: item)
                        }
                }
            }
            .listStyle(.inset)
            .accessibilityIdentifier("vault-items")
        }
    }

    @ViewBuilder
    private func inactiveContextMenu(for item: InactiveVaultItem) -> some View {
        if item.state == .archived {
            Button("Restore to Vault…", systemImage: "arrow.uturn.backward") {
                lifecycleTarget = LifecycleTarget(id: item.id, action: .unarchive)
            }
            .disabled(model.pending)
            Button("Move to Trash…", systemImage: "trash", role: .destructive) {
                lifecycleTarget = LifecycleTarget(id: item.id, action: .trash)
            }
            .disabled(model.pending)
        } else if item.state == .trash {
            Button("Restore…", systemImage: "arrow.uturn.backward") {
                lifecycleTarget = LifecycleTarget(id: item.id, action: .restore)
            }
            .disabled(model.pending)
            Button("Delete Permanently…", systemImage: "trash.slash", role: .destructive) {
                permanentDeleteTarget = item
            }
            .disabled(model.pending)
        }
    }

    @ViewBuilder
    private func itemContextMenu(for item: ItemSummary) -> some View {
        if item.kind == .login {
            Button("Copy Username", systemImage: "person") {
                selectAndRequest(.copy(field: "username"), item: item.id)
            }
            Button("Copy Password", systemImage: "key") {
                selectAndRequest(.copy(field: "password"), item: item.id)
            }
            if item.hasTOTP {
                Button("Copy One-Time Code", systemImage: "clock") {
                    selectAndRequest(.copyTOTP, item: item.id)
                }
            }
            Divider()
        }
        Button("Edit…", systemImage: "pencil") {
            model.select(item.id)
            model.editItemOpen = true
        }
        .disabled(model.pending)
        Button("Archive…", systemImage: "archivebox") {
            model.select(item.id)
            lifecycleTarget = LifecycleTarget(id: item.id, action: .archive)
        }
        .disabled(model.pending)
        Button("Move to Trash…", systemImage: "trash", role: .destructive) {
            model.select(item.id)
            lifecycleTarget = LifecycleTarget(id: item.id, action: .trash)
        }
        .disabled(model.pending)
    }

    private func selectAndRequest(_ operation: ItemOperation, item: UUID) {
        if model.selection != item {
            model.select(item)
        }
        model.request(operation, item: item)
    }

    @ViewBuilder
    private var inspectorColumn: some View {
        if sidebar == .settings {
            SettingsDetailView(category: settingsCategory, model: model)
        } else if let inactive = selectedInactiveItem {
            InactiveItemInspectorView(
                item: inactive,
                pending: model.pending,
                perform: { action in
                    lifecycleTarget = LifecycleTarget(id: inactive.id, action: action)
                },
                onPermanentDelete: {
                    permanentDeleteTarget = inactive
                }
            )
        } else if let detail = model.detail {
            ItemInspectorView(detail: detail, model: model) { action in
                lifecycleTarget = LifecycleTarget(id: detail.summary.id, action: action)
            }
        } else {
            ContentUnavailableView("Select an Item", systemImage: "lock.square.stack")
        }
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
                model.alert = "Could not generate keyfile."
            }
        }
    }

    private func submit(online: Bool) {
        guard !password.isEmpty, !model.pending else { return }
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
            Section("Status") {
                LabeledContent("Location", value: item.state == .archived ? "Archive" : "Trash")
            }
            Section("Actions") {
                if item.state == .archived {
                    Button("Restore to Vault…", systemImage: "arrow.uturn.backward") {
                        perform(.unarchive)
                    }
                    .disabled(pending)
                    Button("Move to Trash…", systemImage: "trash", role: .destructive) {
                        perform(.trash)
                    }
                    .disabled(pending)
                } else if item.state == .trash {
                    Button("Restore…", systemImage: "arrow.uturn.backward") {
                        perform(.restore)
                    }
                    .disabled(pending)
                    Button("Delete Permanently…", systemImage: "trash.slash", role: .destructive) {
                        onPermanentDelete()
                    }
                    .disabled(pending)
                }
            }
        }
        .formStyle(.grouped)
    }
}

private struct ItemListRow: View {
    let item: ItemSummary
    let isSelected: Bool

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
                Text(item.name)
                    .font(.body)
                    .lineLimit(1)
                Text(secondaryLine)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: ClavigerMetrics.Spacing.xs)
            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                if item.favorite {
                    Image(systemName: "star.fill")
                        .font(.caption2)
                        .foregroundStyle(isSelected ? AnyShapeStyle(.primary) : AnyShapeStyle(.yellow))
                        .accessibilityLabel("Favorite")
                }
                if item.reprompt {
                    Image(systemName: "lock.shield")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Protected")
                }
            }
        }
    }
}

private struct ItemInspectorView: View {
    let detail: ItemDetail
    let model: VaultModel
    let onLifecycle: (ItemLifecycleAction) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.none) {
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                HStack(spacing: ClavigerMetrics.Spacing.lg) {
                    ItemBadgeView(name: detail.summary.name, host: detail.summary.host, kind: detail.summary.kind, size: ClavigerMetrics.Badge.inspector)
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                        HStack(spacing: ClavigerMetrics.Spacing.sm) {
                            Text(detail.summary.name)
                                .font(.title2.bold())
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
                    }
                    Spacer()
                    HStack(spacing: ClavigerMetrics.Spacing.md) {
                        Button("Edit", systemImage: "pencil") {
                            model.activity()
                            model.editItemOpen = true
                        }
                        .buttonStyle(.borderless)
                        .labelStyle(.iconOnly)
                        .help("Edit Item (⌘E)")
                        .accessibilityLabel("Edit Item")
                        .disabled(model.pending)

                        Button("Archive", systemImage: "archivebox") {
                            onLifecycle(.archive)
                        }
                        .buttonStyle(.borderless)
                        .labelStyle(.iconOnly)
                        .help("Archive Item (⌘⌫)")
                        .accessibilityLabel("Archive Item")
                        .disabled(model.pending)

                        Button("Move to Trash", systemImage: "trash", role: .destructive) {
                            onLifecycle(.trash)
                        }
                        .buttonStyle(.borderless)
                        .labelStyle(.iconOnly)
                        .help("Move to Trash")
                        .accessibilityLabel("Move to Trash")
                        .disabled(model.pending)
                    }
                }
                if detail.summary.reprompt {
                    Label("Master password required for each protected action", systemImage: "lock.shield")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, ClavigerMetrics.Spacing.xl)
            .padding(.top, ClavigerMetrics.Spacing.lg)
            .padding(.bottom, ClavigerMetrics.Spacing.xs)

            Form {
                if !detail.fields.isEmpty {
                    Section("Details") {
                        VStack(spacing: ClavigerMetrics.Spacing.md) {
                            ForEach(detail.fields) { field in
                                InspectorFieldRow(field: field, itemID: detail.summary.id, model: model)
                            }
                        }
                        .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                    }
                }

                if detail.hasTOTP {
                    Section("One-Time Code") {
                        TOTPRow(itemID: detail.summary.id, reprompt: detail.summary.reprompt, model: model)
                            .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                    }
                }

                Section("Attachments") {
                    AttachmentDownloads(detail: detail, model: model)
                        .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                }

                if !detail.passwordHistory.isEmpty {
                    Section {
                        DisclosureGroup("Password History (\(detail.passwordHistory.count))") {
                            VStack(spacing: ClavigerMetrics.Spacing.sm) {
                                ForEach(detail.passwordHistory) { entry in
                                    PasswordHistoryRow(entry: entry, onCopy: model.copySecret)
                                }
                            }
                            .padding(.top, ClavigerMetrics.Spacing.xs)
                        }
                        .padding(.vertical, ClavigerMetrics.Row.formPaddingV)
                    }
                }
            }
            .formStyle(.grouped)
        }
    }
}

private struct InspectorFieldRow: View {
    let field: ItemField
    let itemID: UUID
    let model: VaultModel
    @State private var hovered = false
    @State private var showLargeType = false
    @State private var pendingLargeType = false
    @FocusState private var actionsFocused: Bool

    private var shown: String? { model.revealed[field.id] }

    private var clickableURL: URL? {
        guard !field.secret, field.id.hasPrefix("uri-"),
              let raw = (shown ?? field.value)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else { return nil }
        if let url = URL(string: raw), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" {
            return url
        }
        return nil
    }

    var body: some View {
        HStack(alignment: field.id == "notes" ? .top : .center, spacing: ClavigerMetrics.Spacing.md) {
            Text(field.label)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: true, vertical: false)

            Spacer(minLength: ClavigerMetrics.Spacing.md)

            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                HStack(spacing: ClavigerMetrics.Spacing.xs) {
                    if field.secret {
                        Button(shown == nil ? "Reveal \(field.label)" : "Hide \(field.label)",
                               systemImage: shown == nil ? "eye" : "eye.slash") {
                            if shown == nil { model.request(.reveal(field: field.id), item: itemID) }
                            else { model.hide(field.id) }
                        }
                        .clavigerIconAction()
                        .focused($actionsFocused)
                        .help(shown == nil ? "Reveal \(field.label)" : "Hide \(field.label)")
                    }
                    if field.id == "password" {
                        Button("Show in Large Type", systemImage: "textformat.size") {
                            if shown != nil {
                                showLargeType = true
                            } else {
                                pendingLargeType = true
                                model.request(.reveal(field: field.id), item: itemID)
                            }
                        }
                        .clavigerIconAction()
                        .focused($actionsFocused)
                        .help("Show in Large Type (⇧⌘L)")
                        .keyboardShortcut("l", modifiers: [.command, .shift])
                    }
                    Button("Copy \(field.label)", systemImage: "doc.on.doc") {
                        model.request(.copy(field: field.id), item: itemID)
                    }
                    .clavigerIconAction()
                    .focused($actionsFocused)
                    .help("Copy \(field.label)")
                }
                .opacity(hovered || shown != nil || actionsFocused ? ClavigerMetrics.Opacity.full : ClavigerMetrics.Opacity.actionIdle)

                if let url = clickableURL {
                    Button {
                        NSWorkspace.shared.open(url)
                    } label: {
                        Text(url.absoluteString)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .multilineTextAlignment(.trailing)
                    }
                    .buttonStyle(.link)
                    .help(url.absoluteString)
                    .accessibilityIdentifier("field-\(field.id)")
                } else if field.id == "notes" {
                    Text(shown ?? field.value ?? "••••••••")
                        .font(.body)
                        .multilineTextAlignment(.leading)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("field-\(field.id)")
                } else {
                    Text(shown ?? field.value ?? "••••••••")
                        .font(field.secret ? .body.monospaced() : .body)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .multilineTextAlignment(.trailing)
                        .textSelection(.enabled)
                        .help(field.secret ? "" : (shown ?? field.value ?? ""))
                        .accessibilityIdentifier("field-\(field.id)")
                }
            }
        }
        .contentShape(Rectangle())
        .onHover { hovered = $0 }
        .onChange(of: shown) {
            if pendingLargeType, shown != nil {
                pendingLargeType = false
                showLargeType = true
            }
        }
        .sheet(isPresented: $showLargeType) {
            if let value = shown ?? field.value {
                LargeTypeSheet(title: field.label, value: value, onCopy: model.copySecret)
            }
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
                Text("\(value.count) characters")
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
            }
            .frame(maxHeight: ClavigerMetrics.LargeType.scrollMaxHeight)

            HStack {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    Label("Letters", systemImage: "circle.fill").foregroundStyle(.primary)
                    Label("Digits", systemImage: "circle.fill").foregroundStyle(.blue)
                    Label("Symbols", systemImage: "circle.fill").foregroundStyle(.orange)
                }
                .font(.caption2)
                Spacer()
                Button("Copy") {
                    onCopy(value)
                }
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(ClavigerMetrics.Spacing.xl)
        .frame(minWidth: ClavigerMetrics.Sheet.largeTypeMinWidth, idealWidth: ClavigerMetrics.Sheet.editorIdealWidth)
    }

    private func color(for ch: Character) -> Color {
        if ch.isNumber { return .blue }
        if ch.isLetter { return .primary }
        return .orange
    }
}

private struct PasswordHistoryRow: View {
    let entry: PasswordHistoryEntry
    let onCopy: (String) -> Void
    @State private var revealed = false

    private var formattedDate: String {
        guard let raw = entry.lastUsedDate else { return "Previous password" }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = iso.date(from: raw) ?? ISO8601DateFormatter().date(from: raw) {
            return date.formatted(date: .abbreviated, time: .shortened)
        }
        return raw
    }

    var body: some View {
        LabeledContent(formattedDate) {
            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                Button(revealed ? "Hide" : "Reveal", systemImage: revealed ? "eye.slash" : "eye") {
                    revealed.toggle()
                }
                .buttonStyle(.borderless)
                .labelStyle(.iconOnly)
                Button("Copy", systemImage: "doc.on.doc") {
                    onCopy(entry.password)
                }
                .buttonStyle(.borderless)
                .labelStyle(.iconOnly)
                Text(revealed ? entry.password : "••••••••")
                    .font(.body.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
        }
    }
}

private struct TOTPRow: View {
    let itemID: UUID
    let reprompt: Bool
    let model: VaultModel
    @State private var hovered = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let period = max(Int(model.code?.period ?? 30), 1)
            let elapsed = Int(context.date.timeIntervalSince1970) % period
            let remaining = period - elapsed
            let progress = Double(remaining) / Double(period)

            LabeledContent("Verification Code") {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        if reprompt && model.code == nil {
                            Button("Reveal One-Time Code", systemImage: "eye") {
                                model.request(.showTOTP, item: itemID)
                            }
                            .buttonStyle(.borderless)
                            .labelStyle(.iconOnly)
                            .help("Reveal one-time code")
                            .accessibilityLabel("Reveal one-time code")
                        }
                        Button("Copy Code", systemImage: "doc.on.doc") {
                            model.request(.copyTOTP, item: itemID)
                        }
                        .buttonStyle(.borderless)
                        .labelStyle(.iconOnly)
                        .help("Copy one-time code")
                        .accessibilityLabel("Copy one-time code")
                    }
                    .opacity(hovered ? ClavigerMetrics.Opacity.full : ClavigerMetrics.Opacity.actionIdle)

                    if model.code != nil {
                        ZStack {
                            Circle()
                                .stroke(.quaternary, lineWidth: ClavigerMetrics.TOTP.ringStroke)
                            Circle()
                                .trim(from: 0, to: progress)
                                .stroke(remaining <= 5 ? Color.orange : Color.accentColor,
                                        style: StrokeStyle(lineWidth: ClavigerMetrics.TOTP.ringStroke, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                            Text("\(remaining)")
                                .font(ClavigerMetrics.Typography.microSemiboldDigit)
                                .foregroundStyle(remaining <= 5 ? .orange : .secondary)
                        }
                        .frame(width: ClavigerMetrics.TOTP.ringSize, height: ClavigerMetrics.TOTP.ringSize)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("Code expires in")
                        .accessibilityValue("\(remaining) seconds remaining")
                    }

                    Text(model.code?.code ?? "••••••")
                        .font(.title3.weight(.medium).monospacedDigit())
                        .textSelection(.enabled)
                        .accessibilityIdentifier("item-totp")
                }
            }
            .contentShape(Rectangle())
            .onHover { hovered = $0 }
        }
    }
}

private struct LifecycleItemSheet: View {
    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    let itemID: UUID
    let action: ItemLifecycleAction
    @State private var password = ""
    @State private var errorMessage: String?
    @State private var submitting = false
    @FocusState private var focused: Bool

    private var title: String {
        switch action {
        case .archive: "Archive Item"
        case .unarchive: "Restore to Vault"
        case .trash: "Move to Trash"
        case .restore: "Restore Item"
        }
    }

    private var confirmLabel: String {
        switch action {
        case .archive: "Archive"
        case .unarchive, .restore: "Restore"
        case .trash: "Move to Trash"
        }
    }

    private var promptText: String {
        switch action {
        case .archive: "Confirm your master password to move this item to the archive."
        case .unarchive: "Confirm your master password to restore this item to your vault."
        case .trash: "Confirm your master password to move this item to the trash."
        case .restore: "Confirm your master password to restore this item from the trash."
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("Master Password", text: $password)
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
                    Button("Cancel") { dismiss() }
                        .disabled(submitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(confirmLabel, role: action == .trash ? .destructive : nil, action: submit)
                        .disabled(password.isEmpty || submitting)
                }
            }
        }
        .frame(minWidth: ClavigerMetrics.Sheet.compactMinWidth, idealWidth: ClavigerMetrics.Sheet.compactIdealWidth)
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
                try await model.changeItemLifecycle(itemID, action: action, password: secret)
                password = ""
                dismiss()
            } catch {
                errorMessage = (error as? PilotError)?.errorDescription ?? "Could not update this item."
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

    var fields: [EditableCustomField] {
        switch self {
        case .sshKey:
            [
                .init(name: "Public Key", value: "", type: 0),
                .init(name: "Private Key", value: "", type: 1),
                .init(name: "Fingerprint", value: "", type: 0),
                .init(name: "Passphrase", value: "", type: 1),
            ]
        case .apiCredential:
            [
                .init(name: "Endpoint", value: "", type: 0),
                .init(name: "API Key", value: "", type: 1),
                .init(name: "API Secret", value: "", type: 1),
                .init(name: "Token", value: "", type: 1),
            ]
        case .server:
            [
                .init(name: "Hostname", value: "", type: 0),
                .init(name: "Port", value: "22", type: 0),
                .init(name: "Username", value: "", type: 0),
                .init(name: "Password", value: "", type: 1),
            ]
        case .database:
            [
                .init(name: "Type", value: "", type: 0),
                .init(name: "Server", value: "", type: 0),
                .init(name: "Port", value: "", type: 0),
                .init(name: "Database", value: "", type: 0),
                .init(name: "Username", value: "", type: 0),
                .init(name: "Password", value: "", type: 1),
            ]
        case .softwareLicense:
            [
                .init(name: "Version", value: "", type: 0),
                .init(name: "License Key", value: "", type: 1),
                .init(name: "Licensed To", value: "", type: 0),
                .init(name: "Order Number", value: "", type: 0),
            ]
        case .document:
            [
                .init(name: "Document Type", value: "", type: 0),
                .init(name: "Reference Number", value: "", type: 0),
                .init(name: "Issued By", value: "", type: 0),
                .init(name: "Expiry Date", value: "", type: 0),
            ]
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
    @State private var showPassword = false
    @State private var showGenerator = false
    @State private var totp = ""
    @State private var uris: [EditableURI] = [EditableURI(uri: "", match: ClavigerPreferences.shared.defaultURIMatch)]
    @State private var cardFields: [String: String] = [:]
    @State private var identityFields: [String: String] = [:]
    @State private var customFields: [EditableCustomField] = []
    @State private var pendingAttachments: [URL] = []
    @State private var notes = ""
    @State private var saving = false
    @State private var confirmDiscard = false

    private var hasUnsavedInput: Bool {
        !name.isEmpty || !username.isEmpty || !password.isEmpty || !totp.isEmpty || !notes.isEmpty ||
        !cardFields.values.allSatisfy(\.isEmpty) || !identityFields.values.allSatisfy(\.isEmpty) ||
        !customFields.isEmpty || !pendingAttachments.isEmpty
    }

    private var canSave: Bool {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, !saving else { return false }
        if kind == .login { return !password.isEmpty }
        return true
    }

    private func binding(for dict: Binding<[String: String]>, key: String) -> Binding<String> {
        Binding(get: { dict.wrappedValue[key] ?? "" }, set: { dict.wrappedValue[key] = $0 })
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Item") {
                    Picker("Type", selection: $kind) {
                        Text("Login").tag(ItemKind.login)
                        Text("Card").tag(ItemKind.card)
                        Text("Identity").tag(ItemKind.identity)
                        Text("Secure Note").tag(ItemKind.note)
                    }
                    .pickerStyle(.segmented)
                    Menu("Quick Template…", systemImage: "square.grid.2x2") {
                        ForEach(QuickTemplate.allCases) { template in
                            Button(template.rawValue) {
                                kind = .note
                                if name.isEmpty { name = template.rawValue }
                                customFields = template.fields
                            }
                        }
                    }
                    TextField("Name", text: $name)
                    if let folders = model.vault?.folders, !folders.isEmpty {
                        Picker("Folder", selection: $folderID) {
                            Text("No Folder").tag(nil as UUID?)
                            ForEach(folders) { folder in
                                Text(folder.name).tag(Optional(folder.id))
                            }
                        }
                    }
                    Toggle("Favorite", isOn: $favorite)
                    Toggle("Require master password re-prompt", isOn: $reprompt)
                }

                switch kind {
                case .login:
                    Section("Credentials") {
                        TextField("Username", text: $username)
                        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.tight) {
                            HStack(spacing: ClavigerMetrics.Spacing.tight) {
                                if showPassword {
                                    TextField("Password", text: $password)
                                        .font(.body.monospaced())
                                } else {
                                    SecureField("Password", text: $password)
                                }
                                Button(showPassword ? "Hide password" : "Show password",
                                       systemImage: showPassword ? "eye.slash" : "eye") {
                                    showPassword.toggle()
                                }
                                .buttonStyle(.borderless)
                                .labelStyle(.iconOnly)
                                .help(showPassword ? "Hide password" : "Show password")
                                Button("Generate Password", systemImage: "dice") {
                                    showGenerator.toggle()
                                }
                                .buttonStyle(.borderless)
                                .labelStyle(.iconOnly)
                                .help("Generate Password")
                                .popover(isPresented: $showGenerator) {
                                    InlineGeneratorPopover(password: $password, showPassword: $showPassword)
                                        .frame(width: ClavigerMetrics.Popover.generatorWidth,
                                               height: ClavigerMetrics.Popover.generatorHeight)
                                }
                            }
                            PasswordStrengthMeter(password: password)
                        }
                        OTPFieldEditor(totp: $totp)
                    }
                    Section("Websites") {
                        ForEach($uris) { $entry in
                            HStack(spacing: ClavigerMetrics.Spacing.tight) {
                                TextField("Website", text: $entry.uri, prompt: Text("https://example.com"))
                                URIMatchPicker(match: $entry.match)
                                Button("Remove Website", systemImage: "minus.circle") {
                                    uris.removeAll { $0.id == entry.id }
                                }
                                .buttonStyle(.borderless)
                                .labelStyle(.iconOnly)
                                .help("Remove Website")
                            }
                        }
                        Button("Add Website", systemImage: "plus") {
                            uris.append(EditableURI(uri: "", match: ClavigerPreferences.shared.defaultURIMatch))
                        }
                    }

                case .card:
                    Section("Card Details") {
                        TextField("Cardholder Name", text: binding(for: $cardFields, key: "cardholderName"))
                        TextField("Brand", text: binding(for: $cardFields, key: "brand"))
                        SecureField("Number", text: binding(for: $cardFields, key: "number"))
                        TextField("Expiration Month", text: binding(for: $cardFields, key: "expMonth"))
                        TextField("Expiration Year", text: binding(for: $cardFields, key: "expYear"))
                        SecureField("Security Code (CVV)", text: binding(for: $cardFields, key: "code"))
                    }

                case .identity:
                    Section("Identity") {
                        TextField("Title", text: binding(for: $identityFields, key: "title"))
                        TextField("First Name", text: binding(for: $identityFields, key: "firstName"))
                        TextField("Middle Name", text: binding(for: $identityFields, key: "middleName"))
                        TextField("Last Name", text: binding(for: $identityFields, key: "lastName"))
                        TextField("Username", text: binding(for: $identityFields, key: "username"))
                        TextField("Company", text: binding(for: $identityFields, key: "company"))
                        TextField("Email", text: binding(for: $identityFields, key: "email"))
                        TextField("Phone", text: binding(for: $identityFields, key: "phone"))
                        SecureField("Social Security Number", text: binding(for: $identityFields, key: "ssn"))
                        SecureField("Passport Number", text: binding(for: $identityFields, key: "passportNumber"))
                        SecureField("License Number", text: binding(for: $identityFields, key: "licenseNumber"))
                    }
                    Section("Address") {
                        TextField("Address 1", text: binding(for: $identityFields, key: "address1"))
                        TextField("Address 2", text: binding(for: $identityFields, key: "address2"))
                        TextField("Address 3", text: binding(for: $identityFields, key: "address3"))
                        TextField("City", text: binding(for: $identityFields, key: "city"))
                        TextField("State / Province", text: binding(for: $identityFields, key: "state"))
                        TextField("Postal Code", text: binding(for: $identityFields, key: "postalCode"))
                        TextField("Country", text: binding(for: $identityFields, key: "country"))
                    }

                case .note:
                    EmptyView()
                }

                Section("Notes") {
                    TextField("Notes", text: $notes, axis: .vertical)
                        .lineLimit(ClavigerMetrics.Control.notesMinLines...ClavigerMetrics.Control.notesMaxLines)
                }

                Section("Custom Fields") {
                    let linkedOptions = EditableCustomField.linkedFieldOptions(for: kind)
                    ForEach($customFields) { $field in
                        HStack(spacing: ClavigerMetrics.Spacing.sm) {
                            TextField("Name", text: $field.name)
                                .layoutPriority(1)
                            Picker("Type", selection: $field.type) {
                                Text("Text").tag(0)
                                Text("Hidden").tag(1)
                                Text("Boolean").tag(2)
                                if !linkedOptions.isEmpty {
                                    Text("Linked").tag(3)
                                }
                            }
                            .labelsHidden()
                            .fixedSize(horizontal: true, vertical: false)
                            if field.type == 3, !linkedOptions.isEmpty {
                                Picker("Linked Field", selection: Binding(
                                    get: { field.linkedId ?? linkedOptions[0].id },
                                    set: { field.linkedId = $0 }
                                )) {
                                    ForEach(linkedOptions, id: \.id) { opt in
                                        Text(opt.label).tag(opt.id)
                                    }
                                }
                                .labelsHidden()
                            } else if field.type == 2 {
                                Toggle("", isOn: Binding(
                                    get: { field.value == "true" },
                                    set: { field.value = $0 ? "true" : "false" }
                                ))
                                .labelsHidden()
                                Spacer()
                            } else if field.type == 1 {
                                SecureField("Value", text: $field.value)
                            } else {
                                TextField("Value", text: $field.value)
                            }
                            Button("Delete Field", systemImage: "trash", role: .destructive) {
                                customFields.removeAll { $0.id == field.id }
                            }
                            .buttonStyle(.borderless)
                            .labelStyle(.iconOnly)
                        }
                    }
                    Button("Add Custom Field", systemImage: "plus") {
                        customFields.append(EditableCustomField(name: "", value: "", type: 0))
                    }
                }

                Section("Attachments") {
                    if pendingAttachments.isEmpty {
                        Label("No attachments staged", systemImage: "paperclip")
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
                                Button("Remove \(url.lastPathComponent)", systemImage: "xmark.circle") {
                                    pendingAttachments.removeAll { $0 == url }
                                }
                                .buttonStyle(.borderless)
                                .labelStyle(.iconOnly)
                                .help("Remove staged attachment")
                            }
                        }
                    }
                    Button("Attach File…", systemImage: "paperclip") {
                        let panel = NSOpenPanel()
                        panel.canChooseDirectories = false
                        panel.allowsMultipleSelection = true
                        panel.prompt = "Attach"
                        if panel.runModal() == .OK {
                            for url in panel.urls where !pendingAttachments.contains(url) {
                                pendingAttachments.append(url)
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        if hasUnsavedInput { confirmDiscard = true } else { dismiss() }
                    }
                    .disabled(saving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                        .disabled(!canSave)
                }
            }
            .alert("Discard unsaved changes?", isPresented: $confirmDiscard) {
                Button("Discard Changes", role: .destructive) { dismiss() }
                Button("Keep Editing", role: .cancel) {}
            }
        }
        .interactiveDismissDisabled(hasUnsavedInput)
        .frame(minWidth: ClavigerMetrics.Sheet.editorMinWidth,
               idealWidth: ClavigerMetrics.Sheet.editorIdealWidth,
               minHeight: ClavigerMetrics.Sheet.editorMinHeight)
    }

    private func save() {
        guard canSave else { return }
        saving = true
        let details: NewItemDetails?
        switch kind {
        case .login:
            let primaryWebsite = uris.first?.uri.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            details = .login(.init(username: username, password: password, website: primaryWebsite))
        case .card:
            details = .personal(.init(kind: .card, fields: cardFields))
        case .identity:
            details = .personal(.init(kind: .identity, fields: identityFields))
        case .note:
            details = nil
        }
        Task {
            let ok = await model.createItem(
                name: name, notes: notes, details: details,
                totp: kind == .login ? totp : nil,
                uris: kind == .login ? uris : [],
                customFields: customFields,
                folderID: folderID, favorite: favorite, reprompt: reprompt,
                pendingAttachments: pendingAttachments
            )
            saving = false
            if ok { dismiss() }
        }
    }
}

private struct EditItemSheet: View {
    private static let cardFieldSpecs: [(key: String, label: String, secret: Bool)] = [
        ("cardholderName", "Cardholder Name", false),
        ("brand", "Brand", false),
        ("number", "Number", true),
        ("expMonth", "Expiration Month", false),
        ("expYear", "Expiration Year", false),
        ("code", "Security Code (CVV)", true),
    ]

    private static let identityPrimarySpecs: [(key: String, label: String, secret: Bool)] = [
        ("title", "Title", false),
        ("firstName", "First Name", false),
        ("middleName", "Middle Name", false),
        ("lastName", "Last Name", false),
        ("username", "Username", false),
        ("company", "Company", false),
        ("email", "Email", false),
        ("phone", "Phone", false),
        ("ssn", "Social Security Number", true),
        ("passportNumber", "Passport Number", true),
        ("licenseNumber", "License Number", true),
    ]

    private static let identityAddressSpecs: [(key: String, label: String)] = [
        ("address1", "Address 1"),
        ("address2", "Address 2"),
        ("address3", "Address 3"),
        ("city", "City"),
        ("state", "State / Province"),
        ("postalCode", "Postal Code"),
        ("country", "Country"),
    ]

    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    let itemID: UUID
    @State private var draft: ItemEditDraft?
    @State private var name = ""
    @State private var username = ""
    @State private var password = ""
    @State private var showPassword = false
    @State private var showGenerator = false
    @State private var totp = ""
    @State private var uris: [EditableURI] = []
    @State private var cardFields: [String: String] = [:]
    @State private var identityFields: [String: String] = [:]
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
    @State private var confirmDiscard = false

    private var pendingChanges: [ItemEdit] {
        guard let draft else { return [] }
        var changes = [ItemEdit]()
        if name != draft.name {
            changes.append(.name(name))
        }
        switch draft.kind {
        case .login:
            if username != (draft.username ?? "") {
                changes.append(.username(username))
            }
            if password != (draft.password ?? ""), !password.isEmpty {
                changes.append(.password(password))
            }
            let trimmedTOTP = totp.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedTOTP != (draft.totp ?? "") {
                changes.append(trimmedTOTP.isEmpty ? .clearTotp : .totp(trimmedTOTP))
            }
            let normalizedURIs = uris.compactMap { entry -> EditableURI? in
                let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : EditableURI(id: entry.id, uri: trimmed, match: entry.match)
            }
            if normalizedURIs.map(\.uri) != draft.uris.map(\.uri) || normalizedURIs.map(\.match) != draft.uris.map(\.match) {
                changes.append(.uris(normalizedURIs))
            }
        case .card:
            for spec in Self.cardFieldSpecs {
                let current = cardFields[spec.key] ?? ""
                let original = draft.cardFields[spec.key] ?? ""
                if current != original {
                    changes.append(.cardField(spec.key, current))
                }
            }
        case .identity:
            let allIdentityKeys = Self.identityPrimarySpecs.map(\.key) + Self.identityAddressSpecs.map(\.key)
            for key in allIdentityKeys {
                let current = identityFields[key] ?? ""
                let original = draft.identityFields[key] ?? ""
                if current != original {
                    changes.append(.identityField(key, current))
                }
            }
        case .note:
            break
        }
        let originalNotes = draft.notes ?? ""
        if notes != originalNotes {
            changes.append(notes.isEmpty ? .clearNotes : .notes(notes))
        }
        if customFields != draft.customFields {
            changes.append(.customFields(customFields))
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
        return password != (draft.password ?? "") && !password.isEmpty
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
                    Section("Item") {
                        TextField("Name", text: $name)
                        if let meta = draft.metadata {
                            Picker("Folder", selection: $folderID) {
                                Text("No Folder").tag(nil as UUID?)
                                ForEach(meta.folders) { folder in
                                    Text(folder.name).tag(Optional(folder.id))
                                }
                            }
                            Toggle("Favorite", isOn: $favorite)
                        }
                        Toggle("Require master password re-prompt", isOn: $reprompt)
                    }

                    switch draft.kind {
                    case .login:
                        Section("Credentials") {
                            TextField("Username", text: $username)
                            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.tight) {
                                HStack(spacing: ClavigerMetrics.Spacing.tight) {
                                    if showPassword {
                                        TextField("Password", text: $password)
                                            .font(.body.monospaced())
                                    } else {
                                        SecureField("Password", text: $password)
                                    }
                                    Button(showPassword ? "Hide password" : "Show password",
                                           systemImage: showPassword ? "eye.slash" : "eye") {
                                        showPassword.toggle()
                                    }
                                    .buttonStyle(.borderless)
                                    .labelStyle(.iconOnly)
                                    .help(showPassword ? "Hide password" : "Show password")
                                    .accessibilityLabel(showPassword ? "Hide password" : "Show password")

                                    Button("Generate Password", systemImage: "dice") {
                                        showGenerator.toggle()
                                    }
                                    .buttonStyle(.borderless)
                                    .labelStyle(.iconOnly)
                                    .help("Generate Password")
                                    .accessibilityLabel("Generate Password")
                                    .popover(isPresented: $showGenerator) {
                                        InlineGeneratorPopover(password: $password, showPassword: $showPassword)
                                            .frame(width: ClavigerMetrics.Popover.generatorWidth,
                                                   height: ClavigerMetrics.Popover.generatorHeight)
                                    }
                                }
                                PasswordStrengthMeter(password: password)
                            }
                            OTPFieldEditor(totp: $totp)
                        }
                        Section {
                            ForEach($uris) { $entry in
                                HStack(spacing: ClavigerMetrics.Spacing.tight) {
                                    TextField("Website", text: $entry.uri, prompt: Text("https://example.com"))
                                    URIMatchPicker(match: $entry.match)
                                    Button("Remove Website", systemImage: "minus.circle") {
                                        uris.removeAll { $0.id == entry.id }
                                    }
                                    .buttonStyle(.borderless)
                                    .labelStyle(.iconOnly)
                                    .help("Remove Website")
                                    .accessibilityLabel("Remove Website")
                                }
                            }
                            Button("Add Website", systemImage: "plus") {
                                uris.append(EditableURI(uri: "", match: ClavigerPreferences.shared.defaultURIMatch))
                            }
                        } header: {
                            Text("Websites")
                        }

                    case .card:
                        Section("Card Details") {
                            ForEach(Self.cardFieldSpecs, id: \.key) { spec in
                                if spec.secret {
                                    secretEditRow(label: spec.label, key: "card.\(spec.key)",
                                                  text: binding(for: $cardFields, key: spec.key))
                                } else {
                                    TextField(spec.label, text: binding(for: $cardFields, key: spec.key))
                                }
                            }
                        }

                    case .identity:
                        Section("Identity") {
                            ForEach(Self.identityPrimarySpecs, id: \.key) { spec in
                                if spec.secret {
                                    secretEditRow(label: spec.label, key: "identity.\(spec.key)",
                                                  text: binding(for: $identityFields, key: spec.key))
                                } else {
                                    TextField(spec.label, text: binding(for: $identityFields, key: spec.key))
                                }
                            }
                        }
                        Section("Address") {
                            ForEach(Self.identityAddressSpecs, id: \.key) { spec in
                                TextField(spec.label, text: binding(for: $identityFields, key: spec.key))
                            }
                        }

                    case .note:
                        EmptyView()
                    }

                    Section("Notes") {
                        TextField("Notes", text: $notes, axis: .vertical)
                            .lineLimit(ClavigerMetrics.Control.notesMinLines...ClavigerMetrics.Control.notesMaxLines)
                    }

                    Section("Custom Fields") {
                        let linkedOptions = EditableCustomField.linkedFieldOptions(for: draft.kind)
                        ForEach($customFields) { $field in
                            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                                TextField("Name", text: $field.name)
                                    .layoutPriority(1)
                                Picker("Type", selection: $field.type) {
                                    Text("Text").tag(0)
                                    Text("Hidden").tag(1)
                                    Text("Boolean").tag(2)
                                    if !linkedOptions.isEmpty {
                                        Text("Linked").tag(3)
                                    }
                                }
                                .labelsHidden()
                                .fixedSize(horizontal: true, vertical: false)
                                if field.type == 3, !linkedOptions.isEmpty {
                                    Picker("Linked Field", selection: Binding(
                                        get: { field.linkedId ?? linkedOptions[0].id },
                                        set: { field.linkedId = $0 }
                                    )) {
                                        ForEach(linkedOptions, id: \.id) { opt in
                                            Text(opt.label).tag(opt.id)
                                        }
                                    }
                                    .labelsHidden()
                                } else if field.type == 2 {
                                    Toggle("", isOn: Binding(
                                        get: { field.value == "true" },
                                        set: { field.value = $0 ? "true" : "false" }
                                    ))
                                    .labelsHidden()
                                    Spacer()
                                } else if field.type == 1 {
                                    SecureField("Value", text: $field.value)
                                } else {
                                    TextField("Value", text: $field.value)
                                }
                                Button("Delete Field", systemImage: "trash", role: .destructive) {
                                    customFields.removeAll { $0.id == field.id }
                                }
                                .buttonStyle(.borderless)
                                .labelStyle(.iconOnly)
                                .help("Delete Custom Field")
                                .accessibilityLabel("Delete Custom Field")
                            }
                        }
                        Button("Add Custom Field", systemImage: "plus") {
                            customFields.append(EditableCustomField(name: "", value: "", type: 0))
                        }
                    }

                    if let detail = model.detail, detail.summary.id == itemID {
                        Section("Attachments") {
                            AttachmentDownloads(detail: detail, model: model) {
                                await model.refreshItemEdit(draft.id)
                            }
                        }
                    }
                    if needsPasswordProof {
                        Section("Verify Master Password") {
                            SecureField("Master Password", text: $passwordProof)
                        }
                    }
                } else if needsUnlockProof {
                    Section("Verify Master Password") {
                        SecureField("Master Password", text: $unlockProof)
                            .onSubmit { Task { await loadDraft(proof: unlockProof) } }
                        Button("Unlock Item for Editing") {
                            Task { await loadDraft(proof: unlockProof) }
                        }
                        .disabled(unlockProof.isEmpty)
                    }
                } else if errorMessage == nil {
                    Section {
                        ProgressView("Loading item…")
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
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
                    Button("Save", action: save)
                        .disabled(draft == nil || pendingChanges.isEmpty ||
                                  name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
                                  (needsPasswordProof && passwordProof.isEmpty) || saving)
                }
            }
            .alert("Discard unsaved changes?", isPresented: $confirmDiscard) {
                Button("Discard Changes", role: .destructive) {
                    if let draft { model.cancelItemEdit(draft.id) }
                    dismiss()
                }
                Button("Keep Editing", role: .cancel) {}
            }
        }
        .interactiveDismissDisabled(!pendingChanges.isEmpty)
        .frame(minWidth: ClavigerMetrics.Sheet.editorMinWidth,
               idealWidth: ClavigerMetrics.Sheet.editorIdealWidth,
               minHeight: ClavigerMetrics.Sheet.editorMinHeight)
        .task {
            await loadDraft(proof: nil)
        }
    }

    private func loadDraft(proof: String?) async {
        errorMessage = nil
        do {
            let loaded = try await model.prepareItemEdit(itemID, password: proof)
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
            customFields = loaded.customFields
            reprompt = loaded.reprompt
            notes = loaded.notes ?? ""
            folderID = loaded.metadata?.folderID
            favorite = loaded.metadata?.favorite ?? false
        } catch PilotError.wrongPassword {
            needsUnlockProof = true
            if proof != nil {
                errorMessage = PilotError.wrongPassword.errorDescription
            }
        } catch {
            errorMessage = (error as? PilotError)?.errorDescription ?? "Could not open item for editing."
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
            Button(shown ? "Hide \(label)" : "Show \(label)", systemImage: shown ? "eye.slash" : "eye") {
                if shown { revealedSecrets.remove(key) } else { revealedSecrets.insert(key) }
            }
            .buttonStyle(.borderless)
            .labelStyle(.iconOnly)
            .help(shown ? "Hide \(label)" : "Show \(label)")
            .accessibilityLabel(shown ? "Hide \(label)" : "Show \(label)")
        }
    }

    private func save() {
        let changes = pendingChanges
        guard let draft, !changes.isEmpty, !saving else { return }
        saving = true
        errorMessage = nil
        let proof = needsPasswordProof ? passwordProof : nil
        Task {
            do {
                try await model.saveItemEdits(draft, changes: changes, passwordProof: proof)
                dismiss()
            } catch {
                if (error as? PilotError) == .wrongPassword {
                    saveProofRequested = true
                    passwordProof = ""
                }
                errorMessage = (error as? PilotError)?.errorDescription ?? "Could not save changes."
                saving = false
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
                    SecureField("Master Password", text: $password)
                        .accessibilityIdentifier("reprompt-password")
                        .focused($focused)
                        .onSubmit(submit)
                        .disabled(submitted)
                } header: {
                    Text("Verify Master Password")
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
                    Button("Cancel", action: model.cancelPrompt)
                        .disabled(submitted)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Continue", action: submit)
                        .disabled(password.isEmpty || submitted)
                }
            }
        }
        .frame(minWidth: ClavigerMetrics.Sheet.compactMinWidth, idealWidth: ClavigerMetrics.Sheet.compactIdealWidth)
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
                Section("Generated Value") {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Text(model.generatedPassword.isEmpty ? emptyMessage : model.generatedPassword)
                            .font(.body.monospaced())
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .accessibilityIdentifier("generated-password")
                        Button("Regenerate", systemImage: "arrow.clockwise", action: generate)
                            .buttonStyle(.borderless)
                            .labelStyle(.iconOnly)
                            .help("Regenerate")
                            .accessibilityLabel("Regenerate")
                    }
                }
                Section("Options") {
                    Picker("Type", selection: $kind) {
                        Text("Password").tag(Kind.password)
                        Text("Passphrase").tag(Kind.passphrase)
                    }
                    .pickerStyle(.segmented)
                    if kind == .password {
                        Stepper("Length: \(options.length)", value: $options.length, in: 8...128)
                        Toggle("Uppercase letters", isOn: $options.uppercase)
                        Toggle("Lowercase letters", isOn: $options.lowercase)
                        Toggle("Digits", isOn: $options.digits)
                        Toggle("Symbols", isOn: $options.symbols)
                    } else {
                        Stepper("Words: \(passphrase.words)", value: $passphrase.words, in: PassphraseOptions.wordCounts)
                    }
                }
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Copy") { model.copyGenerated() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(model.generatedPassword.isEmpty)
                }
            }
        }
        .frame(minWidth: ClavigerMetrics.Sheet.compactMinWidth, idealWidth: ClavigerMetrics.Sheet.compactIdealWidth)
        .onAppear(perform: generate)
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
        kind == .password ? "Choose at least one character group." : "Could not generate a passphrase."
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

private struct TitlebarChromeConfigurator: NSViewRepresentable {
    let transparent: Bool

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async { apply(to: view.window) }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async { apply(to: nsView.window) }
    }

    private func apply(to window: NSWindow?) {
        guard let window else { return }
        window.toolbarStyle = .unified
        window.titleVisibility = .hidden
        window.titlebarSeparatorStyle = transparent ? .none : .automatic
        window.titlebarAppearsTransparent = transparent
        window.toolbar?.showsBaselineSeparator = false
    }
}

extension ItemKind {
    var symbol: String {
        switch self {
        case .login: "key"
        case .note: "note.text"
        case .card: "creditcard"
        case .identity: "person.crop.rectangle"
        }
    }
}
