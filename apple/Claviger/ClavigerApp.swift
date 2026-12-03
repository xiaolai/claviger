import AppKit
import ClavigerCore
import ServiceManagement
import SwiftUI

#if !CLAVIGER_NSH_BUILD
@MainActor
final class ClavigerAppDelegate: NSObject, NSApplicationDelegate {
    static var explicitQuitFromMenuBar = false
    private var closeObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        closeObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let closing = notification.object as? NSWindow, closing.canBecomeMain else { return }
            Task { @MainActor in
                self?.hideToMenuBarIfNoVisibleMainWindows(excluding: closing)
            }
        }
    }

    private func hideToMenuBarIfNoVisibleMainWindows(excluding closing: NSWindow) {
        guard ClavigerPreferences.shared.keepRunningInMenuBar else { return }
        let hasOtherVisibleMain = NSApp.windows.contains {
            $0 !== closing && $0.canBecomeMain && $0.isVisible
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
            for window in NSApp.windows where window.canBecomeMain {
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
        for window in NSApp.windows where window.canBecomeMain {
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
    @Environment(\.openWindow) private var openWindow
    @State private var model: VaultModel
    @State private var touchIDSetup = false
    @State private var vaultHealthOpen = false
    @State private var startAtLogin = SMAppService.mainApp.status == .enabled
    #if CLAVIGER_FIXTURE_BUILD
    private let fixtureAutoSignIn: FixtureConfiguration?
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
                .frame(minWidth: model.phase == .open ? ClavigerMetrics.Window.minOpenWidth : ClavigerMetrics.Window.minLockedWidth,
                       minHeight: ClavigerMetrics.Window.minHeight)
                #if CLAVIGER_NSH_BUILD
                .modifier(QuickAccessRegistration(shortcut: quickAccessDelegate.shortcut, model: model,
                                                  enabled: showsQuickAccess))
                #endif
                .task {
                    #if !CLAVIGER_NSH_BUILD
                    if showsMenuBarExtra {
                        QuickAccessController.shared.configure(model: model) {
                            ClavigerAppDelegate.showMainWindow(openWindow: openWindow)
                        }
                        NativeMessagingBridge.shared.start(model: model)
                    }
                    #else
                    if showsQuickAccess {
                        NativeMessagingBridge.shared.start(model: model)
                    }
                    #endif
                    await model.restore()
                    #if CLAVIGER_FIXTURE_BUILD
                    if let fixtureAutoSignIn, model.phase == .signedOut {
                        model.signIn(fixtureAutoSignIn.password, code: "")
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
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in
                    if ClavigerPreferences.shared.lockOnSleep { model.lock() }
                }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.screensDidSleepNotification)) { _ in
                    if ClavigerPreferences.shared.lockOnSleep { model.lock() }
                }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in
                    if ClavigerPreferences.shared.lockOnScreenLock { model.lock() }
                }
                .onReceive(DistributedNotificationCenter.default().publisher(for: Notification.Name("com.apple.screenIsLocked"))) { _ in
                    if ClavigerPreferences.shared.lockOnScreenLock { model.lock() }
                }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                    NativeMessagingBridge.shared.stop()
                    model.lock()
                }
                .onReceive(Timer.publish(every: 1, on: .main, in: .common).autoconnect()) { _ in
                    Task { await model.heartbeat() }
                }
        }
        .defaultSize(width: ClavigerMetrics.Window.defaultWidth, height: ClavigerMetrics.Window.defaultHeight)
        .windowToolbarStyle(.unified(showsTitle: false))
        .commands {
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
                Button("Sync Vault", action: model.sync)
                    .keyboardShortcut("r")
                    .disabled(model.phase != .open || model.pending)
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
                    if let id = model.selection {
                        model.request(.copy(field: "username"), item: id)
                    }
                }
                .keyboardShortcut("u", modifiers: [.command, .option])
                .disabled(model.phase != .open || model.detail?.fields.contains(where: { $0.id == "username" }) != true)
                Button("Copy Password") {
                    if let id = model.selection {
                        model.request(.copy(field: "password"), item: id)
                    }
                }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(model.phase != .open || model.detail?.fields.contains(where: { $0.id == "password" }) != true)
                Button("Copy One-Time Code") {
                    if let id = model.selection {
                        model.request(.copyTOTP, item: id)
                    }
                }
                .keyboardShortcut("c", modifiers: [.command, .option])
                .disabled(model.phase != .open || model.detail?.hasTOTP != true)
                Divider()
                Button("Edit Item…") {
                    model.activity()
                    model.editItemOpen = true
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
