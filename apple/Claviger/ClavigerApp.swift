import AppKit
import ClavigerCore
import ServiceManagement
import SwiftUI

#if !CLAVIGER_NSH_BUILD
@MainActor
final class ClavigerAppDelegate: NSObject, NSApplicationDelegate {
    static var explicitQuitFromMenuBar = false
    private var closeObserver: NSObjectProtocol?
    private var keyMonitor: Any?
    private weak var vaultModel: VaultModel?

    static func isMainVaultWindow(_ window: NSWindow) -> Bool {
        guard window.canBecomeMain, window.canBecomeKey, !(window is NSPanel) else { return false }
        let className = NSStringFromClass(type(of: window))
        return !className.contains("GlassEffect") && !className.contains("MenuBarExtra")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        closeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let closing = notification.object as? NSWindow, Self.isMainVaultWindow(closing) else { return }
            Task { @MainActor in
                self?.hideToMenuBarIfNoVisibleMainWindows(excluding: closing)
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        QuickAccessController.shared.shutdown()
        if let keyMonitor {
            NSEvent.removeMonitor(keyMonitor)
            self.keyMonitor = nil
        }
    }

    func installKeyMonitor(model: VaultModel) {
        self.vaultModel = model
        guard keyMonitor == nil else { return }
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self else { return event }
            return self.handleKeyDown(event) ? nil : event
        }
    }

    private func handleKeyDown(_ event: NSEvent) -> Bool {
        guard let model = vaultModel,
              let window = event.window,
              Self.isMainVaultWindow(window),
              window.attachedSheet == nil,
              model.phase == .open,
              let itemID = model.selection,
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

        let summary = model.vault?.items.first(where: { $0.id == itemID })
        switch action {
        case .copyUsername:
            let hasUsername = model.detail?.fields.contains(where: { $0.id == "username" })
                ?? (summary?.kind == .login)
            guard hasUsername else { return false }
            model.request(.copy(field: "username"), item: itemID)
            return true
        case .copyPassword:
            let hasPassword = model.detail?.fields.contains(where: { $0.id == "password" })
                ?? (summary?.kind == .login)
            guard hasPassword else { return false }
            model.request(.copy(field: "password"), item: itemID)
            return true
        case .copyOTP:
            let hasTOTP = model.detail?.hasTOTP ?? summary?.hasTOTP ?? false
            guard hasTOTP else { return false }
            model.request(.copyTOTP, item: itemID)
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
        return .terminateNow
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
        guard let image = Bundle.main.image(forResource: "MenuBarIcon") else { return nil }
        image.size = ClavigerMetrics.Control.menuBarIconSize
        image.isTemplate = true
        return image
    }
}
#endif

@main
struct ClavigerApp: App {
    private static let heartbeatTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    @Environment(\.openWindow) private var openWindow
    @State private var model: VaultModel
    @State private var touchIDSetup = false
    @State private var vaultHealthOpen = false
    @State private var startAtLogin = false
    #if CLAVIGER_FIXTURE_BUILD
    private let fixtureAutoSignIn: FixtureConfiguration?
    private let fixtureSoakVaultURL: URL?
    private let fixtureSoakResultURL: URL?
    #endif
    #if CLAVIGER_NSH_BUILD
    @NSApplicationDelegateAdaptor(QuickAccessAppDelegate.self) private var quickAccessDelegate

    private var showsQuickAccess: Bool {
        #if CLAVIGER_FIXTURE_BUILD
        return FixtureArguments().value("--fixture-run") == nil
        #else
        return true
        #endif
    }
    #else
    @NSApplicationDelegateAdaptor(ClavigerAppDelegate.self) private var appDelegate

    private var showsMenuBarExtra: Bool {
        #if CLAVIGER_FIXTURE_BUILD
        return FixtureArguments().value("--fixture-run") == nil
        #else
        return true
        #endif
    }
    #endif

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
        credits.append(NSAttributedString(string: "Author: ", attributes: baseAttributes))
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
        _model = State(initialValue: VaultModel(stateDirectory: base.appendingPathComponent(profile, isDirectory: true), fixtureCA: nil))
        #endif
    }

    @ViewBuilder
    private var vaultContent: some View {
        #if CLAVIGER_NSH_BUILD
        NSHShellWindow(model: model)
        #else
        VaultWindow(model: model)
        #endif
    }

    var body: some Scene {
        Window("Claviger", id: "vault") {
            vaultContent
                .frame(minWidth: ClavigerMetrics.Window.minLockedWidth,
                       minHeight: ClavigerMetrics.Window.minHeight)
                #if CLAVIGER_NSH_BUILD
                .modifier(QuickAccessRegistration(shortcut: quickAccessDelegate.shortcut, model: model,
                                                  enabled: showsQuickAccess))
                #endif
                .task {
                    #if !CLAVIGER_NSH_BUILD
                    appDelegate.installKeyMonitor(model: model)
                    if showsMenuBarExtra {
                        QuickAccessController.shared.configure(model: model) {
                            ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                        }
                        NativeMessagingBridge.shared.start(model: model)
                    }
                    startAtLogin = await Task.detached(priority: .utility) {
                        SMAppService.mainApp.status == .enabled
                    }.value
                    #else
                    if showsQuickAccess {
                        NativeMessagingBridge.shared.start(model: model)
                    }
                    #endif
                    await model.restore()
                    #if CLAVIGER_FIXTURE_BUILD
                    if let fixtureAutoSignIn, model.phase == .signedOut {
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
                .sheet(isPresented: $touchIDSetup) {
                    TouchIDSetupView(model: model)
                }
                .sheet(isPresented: $vaultHealthOpen) {
                    VaultHealthView(model: model)
                }
                .onChange(of: model.phase) {
                    if model.phase != .open {
                        touchIDSetup = false
                        vaultHealthOpen = false
                    }
                }
                .onChange(of: model.touchIDSetupRequested) {
                    if model.touchIDSetupRequested {
                        model.touchIDSetupRequested = false
                        touchIDSetup = true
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
            CommandGroup(replacing: .appInfo) {
                Button("About Claviger") {
                    Self.presentStandardAboutPanel()
                }
            }
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") {
                    #if !CLAVIGER_NSH_BUILD
                    ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                    #endif
                    model.activity()
                    model.openSettingsRequest = UUID()
                }
                .keyboardShortcut(",", modifiers: .command)
                .disabled(model.phase != .open)
            }
            CommandMenu("Vault") {
                #if CLAVIGER_NSH_BUILD
                Button(quickAccessDelegate.shortcut.isRegistered ? "Quick Access (⌃⌥⌘V)" : "Quick Access",
                       action: quickAccessDelegate.shortcut.open)
                #else
                Button("Quick Access (\(ClavigerPreferences.shared.quickAccessShortcut.displayString))") {
                    QuickAccessController.shared.toggle()
                }
                #endif
                Button("New Item…") {
                    model.activity()
                    model.newItemOpen = true
                }
                .keyboardShortcut("n")
                .disabled(model.phase != .open || model.pending || model.vault?.itemCreation != .available)
                Button("Find in Vault", action: model.focusSearch)
                    .keyboardShortcut("f")
                    .disabled(model.phase != .open)
                Button("Search Vault", action: model.focusSearch)
                    .keyboardShortcut("k")
                    .disabled(model.phase != .open)
                Button("Sync Vault", action: model.sync)
                    .keyboardShortcut("r")
                    .disabled(model.phase != .open || model.pending || model.syncing)
                Button("Password Generator…") {
                    model.activity()
                    model.generatorOpen = true
                }
                .keyboardShortcut("g")
                .disabled(model.phase != .open)
                Toggle("Live Sync", isOn: Binding(get: { model.liveSync }, set: { model.liveSync = $0 }))
                Button("Vault Health…") {
                    model.activity()
                    vaultHealthOpen = true
                }
                .disabled(model.phase != .open || model.pending || model.verification != nil || touchIDSetup)
                if model.touchIDCanEnroll || model.touchIDEnrolled {
                    Button(model.touchIDEnrolled ? "Disable Touch ID" : "Enable Touch ID") {
                        if model.touchIDEnrolled { model.setTouchID(password: nil) }
                        else { touchIDSetup = true }
                    }
                    .disabled(model.phase != .open || model.pending || model.verification != nil)
                }
                Button("Lock Vault", action: model.lock)
                    .keyboardShortcut("l")
                    .disabled(model.phase != .open)
                Divider()
                Button("Sign Out", action: model.signOut)
                    .disabled(model.phase == .signedOut || model.pending)
            }
            CommandMenu("Item") {
                Button("Copy Username") {
                    if let id = model.selection ?? model.detail?.summary.id {
                        model.request(.copy(field: "username"), item: id)
                    }
                }
                .disabled(model.phase != .open || model.detail?.fields.contains(where: { $0.id == "username" }) != true)
                Button("Copy Password") {
                    if let id = model.selection ?? model.detail?.summary.id {
                        model.request(.copy(field: "password"), item: id)
                    }
                }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(model.phase != .open || model.detail?.fields.contains(where: { $0.id == "password" }) != true)
                Button("Show Password in Large Type") {
                    if let id = model.selection ?? model.detail?.summary.id {
                        model.activity()
                        model.largeTypeItemTarget = id
                    }
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(model.phase != .open || model.detail?.fields.contains(where: { $0.id == "password" }) != true)
                Button("Copy One-Time Code") {
                    if let id = model.selection ?? model.detail?.summary.id {
                        model.request(.copyTOTP, item: id)
                    }
                }
                .keyboardShortcut("c", modifiers: [.command, .option])
                .disabled(model.phase != .open || model.detail?.hasTOTP != true)
                Divider()
                Button("Edit Item…") {
                    if let id = model.selection {
                        model.activity()
                        model.editItemTarget = id
                    }
                }
                .keyboardShortcut("e", modifiers: [.command])
                .disabled(model.phase != .open || model.selection == nil || model.pending)
                Button("Archive Item…") {
                    if let id = model.selection {
                        model.activity()
                        model.archiveItemTarget = id
                    }
                }
                .keyboardShortcut(.delete, modifiers: [.command])
                .disabled(model.phase != .open || model.selection == nil || model.pending)
            }
        }
        #if CLAVIGER_NSH_BUILD
        MenuBarExtra(isInserted: .constant(showsQuickAccess)) {
            Button("Open Claviger", action: quickAccessDelegate.shortcut.open)
            Button("Lock Vault", action: model.lock)
                .disabled(model.phase != .open)
            Divider()
            Button("Quit Claviger") { NSApp.terminate(nil) }
        } label: {
            Label("Claviger", systemImage: "key")
                .labelStyle(.iconOnly)
                .accessibilityLabel("Claviger")
        }
        .menuBarExtraStyle(.menu)
        #else
        MenuBarExtra(isInserted: .constant(showsMenuBarExtra)) {
            Button("Quick Access (\(ClavigerPreferences.shared.quickAccessShortcut.displayString))") {
                QuickAccessController.shared.toggle()
            }
            Button("Open Claviger") {
                ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
            }
            Button("Lock Vault", action: model.lock)
                .disabled(model.phase != .open)
            Toggle("Start at Login", isOn: Binding(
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
            Button("Quit Claviger") {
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
        #endif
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
                    SecureField("Master Password", text: $password)
                        .accessibilityIdentifier("touch-id-master-password")
                        .focused($focused)
                        .onSubmit(submit)
                        .disabled(submitting)
                } header: {
                    Text("Enable Touch ID")
                } footer: {
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                        Text("Confirm your master password to use Touch ID for offline unlock on this Mac.")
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
                    Button("Enable Touch ID", action: submit)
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
                errorMessage = (error as? PilotError)?.errorDescription ?? "Could not enable Touch ID."
                focused = true
            }
        }
    }
}
