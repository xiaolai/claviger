import AppKit
import ApplicationServices
import Carbon.HIToolbox
import ClavigerCore
import Observation
import SwiftUI

@Observable @MainActor
final class QuickAccessContext {
    var appName: String?
    var bundleID: String?
    var activeTabURL: URL?
    var activeTabTitle: String?
    var urlSource: AutofillURLSource = .none
    var openToken: Int = 0
    @ObservationIgnored var keyActionHandler: ((QuickAccessKeyAction) -> Bool)?

    var autofillContext: AutofillContext {
        AutofillContext(
            appName: appName,
            bundleID: bundleID,
            activeTabURL: activeTabURL,
            activeTabTitle: activeTabTitle,
            urlSource: urlSource
        )
    }
}

private final class FloatingQuickAccessPanel: NSPanel {
    var onEscape: (() -> Void)?
    var onKeyAction: ((QuickAccessKeyAction) -> Bool)?
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }

    override func cancelOperation(_ sender: Any?) {
        onEscape?()
    }

    override func sendEvent(_ event: NSEvent) {
        if event.type == .keyDown {
            let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            var modifiers: QuickAccessKeyModifiers = []
            if flags.contains(.command) { modifiers.insert(.command) }
            if flags.contains(.shift) { modifiers.insert(.shift) }
            if flags.contains(.option) { modifiers.insert(.option) }
            if flags.contains(.control) { modifiers.insert(.control) }
            let hasTextSelection = (firstResponder as? NSTextView)?.selectedRange().length ?? 0 > 0
            if let action = QuickAccessKeyRouter.action(
                keyCode: event.keyCode,
                charactersIgnoringModifiers: event.charactersIgnoringModifiers,
                modifiers: modifiers,
                hasTextSelection: hasTextSelection
            ) {
                if action == .dismiss {
                    onEscape?()
                    return
                }
                if onKeyAction?(action) == true {
                    return
                }
            }
        }
        super.sendEvent(event)
    }
}

@MainActor
final class QuickAccessController: NSObject, NSWindowDelegate {
    static let shared = QuickAccessController()

    private var panel: FloatingQuickAccessPanel?
    private var hotKeyRef: EventHotKeyRef?
    private var eventHandlerRef: EventHandlerRef?
    private var previousApp: NSRunningApplication?
    private var extensionActiveTab: NativeMessagingActiveTab?
    private let context = QuickAccessContext()
    private var model: VaultModel?
    private var openMainWindowAction: (() -> Void)?

    #if CLAVIGER_FIXTURE_BUILD
    var activePanelForFixture: NSPanel? { panel }
    #endif

    func configure(model: VaultModel, openMainWindow: @escaping () -> Void) {
        self.model = model
        self.openMainWindowAction = openMainWindow
        syncHotkeyRegistration()
    }

    func syncHotkeyRegistration() {
        unregisterHotkey()
        if ClavigerPreferences.shared.quickAccessEnabled {
            registerHotkey(ClavigerPreferences.shared.quickAccessShortcut)
        }
    }

    func toggle() {
        if let panel, panel.isVisible {
            dismiss(reactivatePrevious: true)
        } else {
            show()
        }
    }

    private var choosingKeyfile = false
    private var isPresenting = false

    func updateActiveBrowserTab(_ tab: NativeMessagingActiveTab) {
        extensionActiveTab = tab
        if let panel, panel.isVisible,
           UniversalAutofillEngine.isKnownBrowser(bundleID: context.bundleID) {
            context.activeTabURL = tab.parsedURL
            context.activeTabTitle = tab.title
            context.urlSource = tab.parsedURL != nil ? .extensionIPC : .none
        }
    }

    func show() {
        guard let model else { return }
        let front = NSWorkspace.shared.frontmostApplication
        if front?.bundleIdentifier != Bundle.main.bundleIdentifier {
            previousApp = front
        }

        let freshExtensionTab: NativeMessagingActiveTab? = {
            guard let tab = extensionActiveTab, Date().timeIntervalSince(tab.updatedAt) < 600 else {
                return nil
            }
            return tab
        }()

        let resolved = UniversalAutofillEngine.resolveContext(
            appName: previousApp?.localizedName,
            bundleID: previousApp?.bundleIdentifier,
            pid: previousApp?.processIdentifier,
            extensionTabURL: freshExtensionTab?.parsedURL,
            extensionTabTitle: freshExtensionTab?.title
        )
        context.appName = resolved.appName
        context.bundleID = resolved.bundleID
        context.activeTabURL = resolved.activeTabURL
        context.activeTabTitle = resolved.activeTabTitle
        context.urlSource = resolved.urlSource

        let panel = ensurePanel(model: model)
        positionOnActiveScreen(panel)

        isPresenting = true
        NSApp.unhide(nil)
        NSRunningApplication.current.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
        NSApp.activate(ignoringOtherApps: true)
        panel.orderFrontRegardless()
        panel.makeKeyAndOrderFront(nil)
        context.openToken &+= 1
        focusFirstTextField(in: panel)

        DispatchQueue.main.async { [weak self, weak panel] in
            guard let self, let panel, self.panel === panel, panel.isVisible else {
                self?.isPresenting = false
                return
            }
            NSRunningApplication.current.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
            NSApp.activate(ignoringOtherApps: true)
            panel.makeKeyAndOrderFront(nil)
            self.focusFirstTextField(in: panel)
            self.isPresenting = false
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { [weak self, weak panel] in
            guard let self, let panel, self.panel === panel, panel.isVisible else { return }
            if !panel.isKeyWindow {
                NSApp.activate(ignoringOtherApps: true)
                panel.makeKeyAndOrderFront(nil)
            }
            self.focusFirstTextField(in: panel)
        }
    }

    func dismiss(reactivatePrevious: Bool) {
        isPresenting = false
        model?.cancelPrompt()
        let target = previousApp
        previousApp = nil
        panel?.makeFirstResponder(nil)
        panel?.orderOut(nil)
        if reactivatePrevious, let app = target, !app.isTerminated {
            app.activate()
        }
    }

    func dismissAndPaste() {
        let shouldPaste = ClavigerPreferences.shared.quickAccessAutoPaste && AXIsProcessTrusted()
        let targetApp = previousApp
        dismiss(reactivatePrevious: true)
        guard shouldPaste, targetApp != nil else { return }
        postCommandVAfterDelay()
    }

    func dismissAndUniversalAutofill(username: String?, password: String?) {
        let targetApp = previousApp
        let fallbackSecret = (password?.isEmpty == false ? password : nil) ?? username
        dismiss(reactivatePrevious: true)
        guard let targetApp else {
            if let fallbackSecret { model?.copySecret(fallbackSecret) }
            return
        }
        let pid = targetApp.processIdentifier
        let shouldAutoPaste = ClavigerPreferences.shared.quickAccessAutoPaste && AXIsProcessTrusted()
        DispatchQueue.main.asyncAfter(deadline: .now() + ClavigerMetrics.QuickAccess.autoPasteDelay) { [weak self] in
            let result = UniversalAutofillEngine.fillCredentials(
                pid: pid,
                username: username,
                password: password
            )
            switch result {
            case .filledViaAccessibility:
                break
            case .fallbackToClipboard:
                if let fallbackSecret {
                    self?.model?.copySecret(fallbackSecret)
                    if shouldAutoPaste {
                        self?.postCommandV()
                    }
                }
            }
        }
    }

    private func postCommandVAfterDelay() {
        DispatchQueue.main.asyncAfter(deadline: .now() + ClavigerMetrics.QuickAccess.autoPasteDelay) { [weak self] in
            self?.postCommandV()
        }
    }

    private func postCommandV() {
        guard let source = CGEventSource(stateID: .hidSystemState),
              let keyDown = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(kVK_ANSI_V), keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(kVK_ANSI_V), keyDown: false) else {
            return
        }
        keyDown.flags = .maskCommand
        keyUp.flags = .maskCommand
        keyDown.post(tap: .cghidEventTap)
        keyUp.post(tap: .cghidEventTap)
    }

    func openItemInMainWindow(_ itemID: UUID) {
        dismiss(reactivatePrevious: false)
        model?.openItemFromQuickAccess(itemID)
        openMainWindowAction?()
    }

    func windowDidBecomeKey(_ notification: Notification) {
        guard let panel, notification.object as? NSPanel === panel, panel.isVisible else { return }
        focusFirstTextField(in: panel)
        DispatchQueue.main.async { [weak self, weak panel] in
            guard let self, let panel, self.panel === panel, panel.isVisible else { return }
            self.focusFirstTextField(in: panel)
        }
    }

    func windowDidResignKey(_ notification: Notification) {
        guard !isPresenting, panel?.attachedSheet == nil, !choosingKeyfile else { return }
        dismiss(reactivatePrevious: false)
    }

    private func focusFirstTextField(in panel: NSPanel) {
        QuickAccessPanelFocus.focusFirstTextField(in: panel)
    }

    private func chooseKeyfile(completion: @escaping (URL) -> Void) {
        guard let panel, !choosingKeyfile else { return }
        let picker = NSOpenPanel()
        picker.canChooseDirectories = false
        choosingKeyfile = true
        picker.beginSheetModal(for: panel) { response in
            self.choosingKeyfile = false
            if response == .OK, let url = picker.url { completion(url) }
        }
    }

    private func ensurePanel(model: VaultModel) -> FloatingQuickAccessPanel {
        if let existing = panel {
            return existing
        }
        let created = FloatingQuickAccessPanel(
            contentRect: ClavigerMetrics.QuickAccess.initialRect,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        created.isFloatingPanel = true
        created.becomesKeyOnlyIfNeeded = false
        created.level = .floating
        created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        created.isOpaque = false
        created.backgroundColor = .clear
        created.hasShadow = true
        created.isMovableByWindowBackground = true
        created.hidesOnDeactivate = false
        created.delegate = self
        created.onEscape = { [weak self] in
            self?.dismiss(reactivatePrevious: true)
        }
        created.onKeyAction = { [weak self] action in
            self?.context.keyActionHandler?(action) ?? false
        }

        let rootView = QuickAccessView(
            model: model,
            context: context,
            onDismiss: { [weak self] reactivate in
                self?.dismiss(reactivatePrevious: reactivate)
            },
            onChooseKeyfile: chooseKeyfile,
            onDismissAndPaste: { [weak self] in
                self?.dismissAndPaste()
            },
            onDismissAndAutofill: { [weak self] username, password in
                self?.dismissAndUniversalAutofill(username: username, password: password)
            },
            onOpenInMainWindow: { [weak self] itemID in
                self?.openItemInMainWindow(itemID)
            }
        )
        let hosting = NSHostingView(rootView: rootView)
        hosting.wantsLayer = true
        hosting.layer?.backgroundColor = NSColor.clear.cgColor
        created.contentView = hosting
        panel = created
        return created
    }

    private func positionOnActiveScreen(_ panel: NSPanel) {
        let mouse = NSEvent.mouseLocation
        let screen = NSScreen.screens.first(where: { $0.frame.contains(mouse) }) ?? NSScreen.main ?? NSScreen.screens.first
        guard let visible = screen?.visibleFrame else { return }
        let size = panel.frame.size
        let x = visible.midX - size.width / 2
        let y = visible.maxY - size.height - min(ClavigerMetrics.QuickAccess.topOffsetMax, visible.height * ClavigerMetrics.QuickAccess.topOffsetRatio)
        panel.setFrameOrigin(NSPoint(x: round(x), y: round(y)))
    }

    private func registerHotkey(_ shortcut: QuickAccessShortcut) {
        guard hotKeyRef == nil else { return }
        var eventType = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, _, userData -> OSStatus in
                guard let userData else { return noErr }
                let controller = Unmanaged<QuickAccessController>.fromOpaque(userData).takeUnretainedValue()
                Task { @MainActor in
                    controller.toggle()
                }
                return noErr
            },
            1,
            &eventType,
            selfPtr,
            &eventHandlerRef
        )
        guard status == noErr else { return }

        let hotKeyID = EventHotKeyID(signature: OSType(0x434C5651), id: 1) // 'CLVQ'
        RegisterEventHotKey(
            shortcut.keyCode,
            shortcut.modifiers,
            hotKeyID,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
    }

    private func unregisterHotkey() {
        if let ref = hotKeyRef {
            UnregisterEventHotKey(ref)
            hotKeyRef = nil
        }
        if let handler = eventHandlerRef {
            RemoveEventHandler(handler)
            eventHandlerRef = nil
        }
    }
}
