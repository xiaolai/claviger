import AppKit
import ClavigerCore
import ServiceManagement
import SwiftUI

@MainActor
final class ClavigerAppDelegate: NSObject, NSApplicationDelegate {
    static var explicitQuitFromMenuBar = false
    private var keyMonitor: Any?
    private weak var vaultModel: VaultModel?
    private var openWindowHandler: (() -> Void)?
    private var pendingIncomingURLs: [URL] = []
    private var terminationCleanupStarted = false
    private var terminationCleanupFinished = false

    static func isMainVaultWindow(_ window: NSWindow) -> Bool {
        guard window.canBecomeMain, window.canBecomeKey, !(window is NSPanel) else { return false }
        let className = NSStringFromClass(type(of: window))
        return !className.contains("GlassEffect") && !className.contains("MenuBarExtra")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleWindowWillClose(_:)),
            name: NSWindow.willCloseNotification,
            object: nil
        )
    }

    @objc private func handleWindowWillClose(_ notification: Notification) {
        guard let closing = notification.object as? NSWindow, Self.isMainVaultWindow(closing) else { return }
        Task { @MainActor in
            self.hideToMenuBarIfNoVisibleMainWindows(excluding: closing)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        NotificationCenter.default.removeObserver(self, name: NSWindow.willCloseNotification, object: nil)
        QuickAccessController.shared.shutdown()
        if let keyMonitor {
            NSEvent.removeMonitor(keyMonitor)
            self.keyMonitor = nil
        }
    }

    func installKeyMonitor(model: VaultModel, openWindow: OpenWindowAction? = nil) {
        self.vaultModel = model
        if let openWindow {
            self.openWindowHandler = {
                Self.showMainWindow(openWindow: openWindow)
            }
        }
        if !pendingIncomingURLs.isEmpty {
            let queued = pendingIncomingURLs
            pendingIncomingURLs.removeAll()
            for url in queued {
                model.handleIncomingURL(url)
            }
        }
        guard keyMonitor == nil else { return }
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self else { return event }
            return self.handleKeyDown(event) ? nil : event
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        let supportedURLs = urls.filter { url in
            guard let scheme = url.scheme?.lowercased() else { return false }
            #if CLAVIGER_FIXTURE_BUILD
            if scheme == "claviger" { return true }
            #endif
            return scheme == "otpauth" || scheme == "apple-otpauth"
        }
        guard !supportedURLs.isEmpty else { return }
        if let openWindowHandler {
            openWindowHandler()
        } else {
            Self.showMainWindow(openWindow: nil)
        }
        if let model = vaultModel {
            for url in supportedURLs {
                model.handleIncomingURL(url)
            }
        } else {
            pendingIncomingURLs.append(contentsOf: supportedURLs)
        }
    }

    private func handleKeyDown(_ event: NSEvent) -> Bool {
        guard let model = vaultModel,
              let window = event.window,
              Self.isMainVaultWindow(window),
              window.attachedSheet == nil,
              model.phase == .open,
              let activeRef = model.workspaceSelection,
              model.verification == nil,
              !model.newItemOpen,
              model.editItemTarget == nil,
              !model.generatorOpen else {
            return false
        }

        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        var modifiers: QuickAccessKeyModifiers = []
        if flags.contains(.command) { modifiers.insert(.command) }
        if flags.contains(.shift) { modifiers.insert(.shift) }
        if flags.contains(.option) { modifiers.insert(.option) }
        if flags.contains(.control) { modifiers.insert(.control) }

        // Yield to Carbon RegisterEventHotKey if the in-app keyDown matches the active Quick Access shortcut
        // so local monitors never double-fire or interfere with the global hotkey.
        if ClavigerPreferences.shared.quickAccessEnabled,
           QuickAccessHotKeyDescriptor.matches(
               keyCode: event.keyCode,
               modifiers: modifiers,
               descriptor: ClavigerPreferences.shared.quickAccessShortcut.hotKeyDescriptor
           ) {
            return false
        }

        let textView = window.firstResponder as? NSTextView
        let isEditingText = textView?.isEditable == true || (window.firstResponder is NSTextField)
        let hasTextSelection = (textView?.selectedRange().length ?? 0) > 0

        guard let action = QuickAccessKeyRouter.vaultWindowAction(
            keyCode: event.keyCode,
            charactersIgnoringModifiers: event.charactersIgnoringModifiers,
            modifiers: modifiers,
            isEditingText: isEditingText,
            hasTextSelection: hasTextSelection
        ) else {
            return false
        }

        let matchingDetail = (model.detail?.summary.workspaceKey == activeRef) ? model.detail : nil
        let summary = model.allWorkspaceItems.first(where: { $0.workspaceKey == activeRef }) ?? matchingDetail?.summary
        switch action {
        case .copyUsername:
            let hasUsername = matchingDetail?.fields.contains(where: { $0.id == "username" })
                ?? (summary?.kind == .login)
            guard hasUsername else { return false }
            model.request(.copy(field: "username"), item: activeRef.itemID, vaultID: activeRef.vaultID, useExplicitVaultID: true)
            return true
        case .copyPassword:
            let hasPassword = matchingDetail?.fields.contains(where: { $0.id == "password" })
                ?? (summary?.kind == .login)
            guard hasPassword else { return false }
            model.request(.copy(field: "password"), item: activeRef.itemID, vaultID: activeRef.vaultID, useExplicitVaultID: true)
            return true
        case .copyOTP:
            let hasTOTP = matchingDetail?.hasTOTP ?? summary?.hasTOTP ?? false
            guard hasTOTP else { return false }
            model.request(.copyTOTP, item: activeRef.itemID, vaultID: activeRef.vaultID, useExplicitVaultID: true)
            return true
        }
    }

    private func hideToMenuBarIfNoVisibleMainWindows(excluding closing: NSWindow) {
        guard ClavigerPreferences.shared.keepRunningInMenuBar else { return }
        let hasOtherVisibleMain = NSApp.windows.contains {
            $0 !== closing && Self.isMainVaultWindow($0) && $0.isVisible
        }
        if !hasOtherVisibleMain {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        !ClavigerPreferences.shared.keepRunningInMenuBar
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard Self.explicitQuitFromMenuBar || !ClavigerPreferences.shared.keepRunningInMenuBar else {
            for window in NSApp.windows where Self.isMainVaultWindow(window) {
                window.orderOut(nil)
            }
            NSApp.hide(nil)
            NSApp.setActivationPolicy(.accessory)
            return .terminateCancel
        }
        guard !terminationCleanupFinished, let vaultModel else {
            return .terminateNow
        }
        guard !terminationCleanupStarted else {
            return .terminateLater
        }
        terminationCleanupStarted = true
        Task { @MainActor [weak self] in
            await vaultModel.shutdownForTermination()
            self?.terminationCleanupFinished = true
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Self.showMainWindow(openWindow: nil)
        return true
    }

    static func showMainWindow(openWindow: OpenWindowAction?) {
        NSApp.setActivationPolicy(.regular)
        NSApp.unhide(nil)
        NSApp.activate(ignoringOtherApps: true)
        openWindow?(id: "vault")
        for window in NSApp.windows where Self.isMainVaultWindow(window) {
            window.makeKeyAndOrderFront(nil)
        }
    }

    static var menuBarTemplateImage: NSImage? {
        let loaded = Bundle.main.url(forResource: "MenuBarIcon", withExtension: "pdf")
            .flatMap { NSImage(contentsOf: $0) }
            ?? Bundle.main.image(forResource: "MenuBarIcon")
        guard let image = loaded else { return nil }
        image.size = ClavigerMetrics.Control.menuBarIconSize
        image.isTemplate = true
        return image
    }
}

@main
struct ClavigerApp: App {
    private static let heartbeatTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    @Environment(\.openWindow) private var openWindow
    @State private var model: VaultModel
    @State private var l10n = ClavigerLocalizationStore.shared
    @State private var startAtLogin = false
    #if CLAVIGER_FIXTURE_BUILD
    private let fixtureAutoSignIn: FixtureConfiguration?
    private let fixtureSoakVaultURL: URL?
    private let fixtureSoakResultURL: URL?
    #endif
    @NSApplicationDelegateAdaptor(ClavigerAppDelegate.self) private var appDelegate

    private var showsMenuBarExtra: Bool {
        #if CLAVIGER_FIXTURE_BUILD
        return FixtureArguments().value("--fixture-run") == nil
        #else
        return true
        #endif
    }

    @MainActor
    private static func presentStandardAboutPanel() {
        let paragraph = NSMutableParagraphStyle()
        paragraph.alignment = .center
        paragraph.paragraphSpacing = ClavigerMetrics.Spacing.xs

        let baseAttributes: [NSAttributedString.Key: Any] = [
            .font: NSFont.labelFont(ofSize: NSFont.smallSystemFontSize),
            .foregroundColor: NSColor.secondaryLabelColor,
            .paragraphStyle: paragraph,
        ]
        let credits = NSMutableAttributedString()
        credits.append(NSAttributedString(string: L10n("app.about.author_prefix"), attributes: baseAttributes))
        credits.append(NSAttributedString(
            string: "\(ClavigerBuildInfo.authorHandle) (\(ClavigerBuildInfo.authorURLString))",
            attributes: baseAttributes.merging([.link: ClavigerBuildInfo.authorURL]) { _, new in new }
        ))
        credits.append(NSAttributedString(string: "\nGitHub: ", attributes: baseAttributes))
        credits.append(NSAttributedString(
            string: ClavigerBuildInfo.repositoryDisplayName,
            attributes: baseAttributes.merging([.link: ClavigerBuildInfo.repositoryURL]) { _, new in new }
        ))

        NSApp.activate(ignoringOtherApps: true)
        NSApp.orderFrontStandardAboutPanel(options: [
            .credits: credits,
        ])
    }

    init() {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        #if CLAVIGER_FIXTURE_BUILD
        let arguments = FixtureArguments()
        if let command = arguments.value("--fixture-run") {
            NSApplication.shared.setActivationPolicy(.prohibited)
            Task { @MainActor in await FixtureRunner.run(command, arguments: arguments) }
        }
        let fixtureConfig = try? arguments.configuration()
        fixtureAutoSignIn = CommandLine.arguments.contains("--fixture-auto-sign-in") &&
            arguments.stateDirectory != nil && fixtureConfig?.url.hasPrefix("https://localhost:") == true &&
            fixtureConfig?.primaryEmail.hasSuffix("@claviger.invalid") == true ? fixtureConfig : nil
        fixtureSoakVaultURL = arguments.value("--fixture-soak-vault").map { URL(fileURLWithPath: $0) }
        fixtureSoakResultURL = arguments.value("--fixture-soak-result").map { URL(fileURLWithPath: $0) }
        let directory = arguments.stateDirectory ?? base.appendingPathComponent("Claviger Fixture", isDirectory: true)
        let model = VaultModel(stateDirectory: directory, fixtureCA: try? fixtureConfig?.certificateDER())
        if let fixtureConfig {
            model.server = fixtureConfig.url
            model.email = fixtureConfig.primaryEmail
        }
        _model = State(initialValue: model)
        #else
        #if CLAVIGER_WRITE_BUILD
        let profile = "Claviger Vault"
        #else
        let profile = "Claviger"
        #endif
        let stateDirectory: URL
        if let groupContainer = ClavigerAppGroup.macOSContainerURL() {
            stateDirectory = groupContainer.appendingPathComponent(profile, isDirectory: true)
        } else {
            stateDirectory = base.appendingPathComponent(profile, isDirectory: true)
        }
        _model = State(initialValue: VaultModel(stateDirectory: stateDirectory, fixtureCA: nil))
        #endif
    }

    @ViewBuilder
    private var vaultContent: some View {
        #if CLAVIGER_FIXTURE_BUILD
        VaultWindow(model: model)
            .preferredColorScheme(model.fixtureColorScheme)
        #else
        VaultWindow(model: model)
        #endif
    }

    var body: some Scene {
        Window("Claviger", id: "vault") {
            let _ = l10n.revision
            vaultContent
                .environment(\.locale, l10n.effectiveLocale)
                .environment(\.layoutDirection, l10n.effectiveLayoutDirection)
                .frame(minWidth: ClavigerMetrics.Window.minLockedWidth,
                       minHeight: ClavigerMetrics.Window.minHeight)
                .task {
                    appDelegate.installKeyMonitor(model: model, openWindow: openWindow)
                    if showsMenuBarExtra {
                        QuickAccessController.shared.configure(model: model) {
                            ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                        }
                        #if !CLAVIGER_APP_STORE
                        NativeMessagingBridge.shared.start(model: model)
                        BiometricCLIBridge.shared.start(model: model)
                        #endif
                    }
                    startAtLogin = await Task.detached(priority: .utility) {
                        SMAppService.mainApp.status == .enabled
                    }.value
                    await model.restore()
                    #if CLAVIGER_FIXTURE_BUILD
                    if let i18nCaptureIdx = CommandLine.arguments.firstIndex(of: "--fixture-capture-i18n"),
                       i18nCaptureIdx + 1 < CommandLine.arguments.count {
                        let outDir = CommandLine.arguments[i18nCaptureIdx + 1]
                        await FixtureLocalSoak.captureI18nProof(model: model, outputDir: outDir)
                    } else if let emptyImpIdx = CommandLine.arguments.firstIndex(of: "--fixture-capture-empty-import"),
                       emptyImpIdx + 1 < CommandLine.arguments.count {
                        let outDir = CommandLine.arguments[emptyImpIdx + 1]
                        await FixtureLocalSoak.captureEmptyVaultImportProof(model: model, outputDir: outDir)
                    } else if let qaCaptureIdx = CommandLine.arguments.firstIndex(of: "--fixture-capture-qa-locked"),
                       qaCaptureIdx + 1 < CommandLine.arguments.count {
                        let outPath = CommandLine.arguments[qaCaptureIdx + 1]
                        await FixtureLocalSoak.captureQuickAccessLocked(model: model, outputPath: outPath)
                    } else if let lockCaptureIdx = CommandLine.arguments.firstIndex(of: "--fixture-capture-touchid-lock"),
                       lockCaptureIdx + 1 < CommandLine.arguments.count {
                        let outDir = CommandLine.arguments[lockCaptureIdx + 1]
                        await FixtureLocalSoak.captureTouchIDLockScreenProof(model: model, outputDir: outDir)
                    } else if let fixtureAutoSignIn, model.phase == .signedOut {
                        model.signIn(fixtureAutoSignIn.password, code: "")
                    } else if let soakURL = fixtureSoakVaultURL {
                        if CommandLine.arguments.contains("--fixture-seed-only") {
                            await FixtureLocalSoak.seedAndExit(vaultURL: soakURL)
                        } else {
                            await FixtureLocalSoak.run(
                                model: model,
                                vaultURL: soakURL,
                                resultURL: fixtureSoakResultURL
                            )
                        }
                    }
                    #endif
                }
                .sheet(isPresented: $model.touchIDSetupOpen) {
                    TouchIDSetupView(model: model)
                }
                .sheet(isPresented: $model.vaultHealthOpen) {
                    VaultHealthView(model: model)
                        .frame(
                            minWidth: ClavigerMetrics.Sheet.healthMinWidth,
                            idealWidth: ClavigerMetrics.Sheet.healthIdealWidth,
                            minHeight: ClavigerMetrics.Sheet.healthMinHeight,
                            idealHeight: ClavigerMetrics.Sheet.healthIdealHeight
                        )
                }
                .onChange(of: l10n.isRTL, initial: true) { _, isRTL in
                    let dir: NSUserInterfaceLayoutDirection = isRTL ? .rightToLeft : .leftToRight
                    for window in NSApp.windows where ClavigerAppDelegate.isMainVaultWindow(window) {
                        window.contentView?.userInterfaceLayoutDirection = dir
                    }
                }
                .onOpenURL { url in
                    ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                    model.handleIncomingURL(url)
                }
                .onChange(of: model.phase) {
                    if model.phase != .open {
                        model.touchIDSetupOpen = false
                        model.vaultHealthOpen = false
                    } else if model.pendingOTPAuthPayload != nil {
                        model.newItemOpen = true
                    }
                }
                .onChange(of: model.touchIDSetupRequested) {
                    if model.touchIDSetupRequested {
                        model.touchIDSetupRequested = false
                        model.touchIDSetupOpen = true
                    }
                }
                .task(id: model.liveSync && model.phase == .open) {
                    if model.liveSync && model.phase == .open { await model.watchForVaultChanges() }
                }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification).receive(on: RunLoop.main)) { _ in
                    if ClavigerPreferences.shared.lockOnSleep { model.lock() }
                }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.screensDidSleepNotification).receive(on: RunLoop.main)) { _ in
                    if ClavigerPreferences.shared.lockOnSleep { model.lock() }
                }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification).receive(on: RunLoop.main)) { _ in
                    if ClavigerPreferences.shared.lockOnScreenLock { model.lock() }
                }
                .onReceive(DistributedNotificationCenter.default().publisher(for: Notification.Name("com.apple.screenIsLocked")).receive(on: RunLoop.main)) { _ in
                    if ClavigerPreferences.shared.lockOnScreenLock { model.lock() }
                }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                    NativeMessagingBridge.shared.stop()
                    BiometricCLIBridge.shared.stop()
                    model.lock()
                }
                .onReceive(Self.heartbeatTimer) { _ in
                    Task { await model.heartbeat() }
                }
        }
        .defaultSize(width: ClavigerMetrics.Window.defaultWidth, height: ClavigerMetrics.Window.defaultHeight)
        .windowResizability(.contentMinSize)
        .windowToolbarStyle(.unified(showsTitle: false))
        .commands {
            let _ = l10n.revision
            CommandGroup(replacing: .appInfo) {
                Button(L10n("app.menu.about")) {
                    Self.presentStandardAboutPanel()
                }
            }
            CommandGroup(after: .newItem) {
                Divider()
                Button(L10n("app.menu.import_vault")) {
                    ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                    model.activity()
                    model.importWizardOpen = true
                }
                .keyboardShortcut("i", modifiers: [.command, .shift])
                .disabled(model.phase != .open || model.pending)

                Button(L10n("app.menu.export_vault")) {
                    ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                    model.activity()
                    model.openDataFoldersRequest = UUID()
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(model.phase != .open || model.pending)
            }
            CommandGroup(replacing: .appSettings) {
                Button(L10n("app.menu.settings")) {
                    ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                    model.activity()
                    model.openSettingsRequest = UUID()
                }
                .keyboardShortcut(",", modifiers: .command)
                .disabled(model.phase != .open)
            }
            CommandMenu(L10n("app.menu.vault")) {
                Button(L10n("app.menu.quick_access_fmt", ClavigerPreferences.shared.quickAccessShortcut.displayString)) {
                    QuickAccessController.shared.toggle()
                }
                Button(L10n("app.menu.new_item")) {
                    model.activity()
                    model.newItemOpen = true
                }
                .keyboardShortcut("n")
                .disabled(model.phase != .open || model.pending || model.vault == nil || model.vault?.itemCreation == .unavailable)
                Button(L10n("app.menu.find_in_vault"), action: model.focusSearch)
                    .keyboardShortcut("f")
                    .disabled(model.phase != .open)
                Button(L10n("app.menu.search_vault"), action: model.focusSearch)
                    .keyboardShortcut("k")
                    .disabled(model.phase != .open)
                Button(L10n("app.menu.sync_vault"), action: model.sync)
                    .keyboardShortcut("r")
                    .disabled(model.phase != .open || model.pending || model.syncing)
                Button(L10n("app.menu.password_generator")) {
                    model.activity()
                    model.generatorOpen = true
                }
                .keyboardShortcut("g")
                .disabled(model.phase != .open)
                Toggle(L10n("app.menu.live_sync"), isOn: Binding(get: { model.liveSync }, set: { model.liveSync = $0 }))
                    .disabled(model.phase != .open || model.isLocalVault)
                Button(L10n("app.menu.vault_health")) {
                    model.activity()
                    model.vaultHealthOpen = true
                }
                .disabled(model.phase != .open || model.pending || model.verification != nil || model.touchIDSetupOpen)
                if model.touchIDCanEnroll || model.touchIDEnrolled {
                    Button(model.touchIDEnrolled ? L10n("app.menu.disable_touch_id") : L10n("app.menu.enable_touch_id")) {
                        if model.touchIDEnrolled { model.setTouchID(password: nil) }
                        else { model.touchIDSetupOpen = true }
                    }
                    .disabled(model.phase != .open || model.pending || model.verification != nil)
                }
                Button(L10n("app.menu.lock_vault"), action: model.lock)
                    .keyboardShortcut("l")
                    .disabled(model.phase != .open)
                Divider()
                Button(model.isLocalVault ? L10n("auth.local.close_vault") : L10n("app.menu.sign_out"), action: model.signOut)
                    .disabled(model.phase == .signedOut || model.pending)
            }
            CommandMenu(L10n("app.menu.item")) {
                let activeRef = model.workspaceSelection ?? model.detail?.summary.workspaceKey
                let matchingDetail = activeRef.flatMap { ref in
                    model.detail?.summary.workspaceKey == ref ? model.detail : nil
                }
                Button(L10n("app.menu.copy_username")) {
                    if let target = activeRef {
                        model.request(.copy(field: "username"), item: target.itemID, vaultID: target.vaultID, useExplicitVaultID: true)
                    }
                }
                .disabled(model.phase != .open || matchingDetail?.fields.contains(where: { $0.id == "username" }) != true)
                Button(L10n("app.menu.copy_password")) {
                    if let target = activeRef {
                        model.request(.copy(field: "password"), item: target.itemID, vaultID: target.vaultID, useExplicitVaultID: true)
                    }
                }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(model.phase != .open || matchingDetail?.fields.contains(where: { $0.id == "password" }) != true)
                Button(L10n("app.menu.show_large_type")) {
                    if let target = activeRef {
                        model.activity()
                        model.largeTypeItemTarget = target
                    }
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(model.phase != .open || matchingDetail?.fields.contains(where: { $0.id == "password" }) != true)
                Button(L10n("app.menu.copy_otp")) {
                    if let target = activeRef {
                        model.request(.copyTOTP, item: target.itemID, vaultID: target.vaultID, useExplicitVaultID: true)
                    }
                }
                .keyboardShortcut("c", modifiers: [.command, .option])
                .disabled(model.phase != .open || matchingDetail?.hasTOTP != true)
                Divider()
                Button(L10n("app.menu.edit_item")) {
                    if let target = model.workspaceSelection {
                        model.activity()
                        model.editItemTarget = target
                    }
                }
                .keyboardShortcut("e", modifiers: [.command])
                .disabled(model.phase != .open || model.workspaceSelection == nil || model.pending)
                Button(L10n("app.menu.archive_item")) {
                    if let target = model.workspaceSelection {
                        model.activity()
                        model.archiveItemTarget = target
                    }
                }
                .keyboardShortcut(.delete, modifiers: [.command])
                .disabled(model.phase != .open || model.workspaceSelection == nil || model.pending)
            }
        }
        MenuBarExtra(isInserted: .constant(showsMenuBarExtra)) {
            let _ = l10n.revision
            Button(L10n("app.menu.quick_access_fmt", ClavigerPreferences.shared.quickAccessShortcut.displayString)) {
                QuickAccessController.shared.toggle()
            }
            Button(L10n("app.menu.open_claviger")) {
                ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
            }
            Button(L10n("app.menu.lock_vault"), action: model.lock)
                .disabled(model.phase != .open)
            Toggle(L10n("app.menu.start_at_login"), isOn: Binding(
                get: { startAtLogin },
                set: { enabled in
                    do {
                        if enabled {
                            try SMAppService.mainApp.register()
                        } else {
                            try SMAppService.mainApp.unregister()
                        }
                        startAtLogin = SMAppService.mainApp.status == .enabled
                    } catch {
                        startAtLogin = SMAppService.mainApp.status == .enabled
                    }
                }
            ))
            Divider()
            Button(L10n("app.menu.quit")) {
                ClavigerAppDelegate.explicitQuitFromMenuBar = true
                NSApp.terminate(nil)
            }
        } label: {
            if let template = ClavigerAppDelegate.menuBarTemplateImage {
                Image(nsImage: template)
                    .accessibilityLabel("Claviger")
            } else {
                Label("Claviger", systemImage: "key.fill")
                    .labelStyle(.iconOnly)
                    .accessibilityLabel("Claviger")
            }
        }
        .menuBarExtraStyle(.menu)
    }
}

private struct TouchIDSetupView: View {
    @Environment(\.dismiss) private var dismiss
    let model: VaultModel
    @State private var password = ""
    @State private var errorMessage: String?
    @State private var submitting = false
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField(L10n("auth.master_password_title"), text: $password)
                        .accessibilityIdentifier("touch-id-master-password")
                        .focused($focused)
                        .onSubmit(submit)
                        .disabled(submitting)
                } header: {
                    Text(L10n("app.menu.enable_touch_id"))
                } footer: {
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                        Text(L10n("auth.touch_id.setup_footer"))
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
                    Button(L10n("app.menu.enable_touch_id"), action: submit)
                        .disabled(password.isEmpty || submitting)
                }
            }
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.compactMinWidth,
            idealWidth: ClavigerMetrics.Sheet.compactIdealWidth,
            minHeight: ClavigerMetrics.Sheet.touchIDMinHeight,
            idealHeight: ClavigerMetrics.Sheet.touchIDIdealHeight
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
                try await model.enableTouchID(password: secret)
                password = ""
                dismiss()
            } catch {
                errorMessage = (error as? PilotError)?.errorDescription ?? L10n("auth.touch_id.enable_failed")
                focused = true
            }
        }
    }
}
