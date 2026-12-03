import Carbon
import Observation
import OSLog
import SwiftUI

@MainActor
final class QuickAccessAppDelegate: NSObject, NSApplicationDelegate {
    let shortcut = GlobalVaultShortcut()

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationWillTerminate(_ notification: Notification) { shortcut.uninstall() }
}

/// Owned by the application so the shortcut can reopen a closed vault window.
@Observable
@MainActor
final class GlobalVaultShortcut {
    private nonisolated static let signature: OSType = 0x434C5647 // CLVG
    private let logger = Logger(subsystem: "pro.claviger.macos", category: "QuickAccess")
    private var registration: Registration?
    private var action: (() -> Void)?

    var isRegistered: Bool { registration != nil }
    func open() { action?() }

    func uninstall() {
        if let registration {
            UnregisterEventHotKey(registration.hotKey)
            RemoveEventHandler(registration.handler)
            self.registration = nil
        }
        action = nil
    }

    func install(action: @escaping () -> Void) {
        self.action = action
        guard registration == nil else { return }

        var event = EventTypeSpec(eventClass: OSType(kEventClassKeyboard),
                                  eventKind: UInt32(kEventHotKeyPressed))
        var handler: EventHandlerRef?
        let context = Unmanaged.passUnretained(self).toOpaque()
        let target = GetApplicationEventTarget()
        let handlerStatus = InstallEventHandler(target, { _, event, context in
            guard let event, let context else { return OSStatus(eventNotHandledErr) }
            var identifier = EventHotKeyID()
            let status = GetEventParameter(event, EventParamName(kEventParamDirectObject),
                                           EventParamType(typeEventHotKeyID), nil,
                                           MemoryLayout<EventHotKeyID>.size, nil, &identifier)
            guard status == noErr, identifier.signature == GlobalVaultShortcut.signature,
                  identifier.id == 1 else {
                return OSStatus(eventNotHandledErr)
            }
            let shortcut = Unmanaged<GlobalVaultShortcut>.fromOpaque(context).takeUnretainedValue()
            MainActor.assumeIsolated { shortcut.open() }
            return noErr
        }, 1, &event, context, &handler)
        guard handlerStatus == noErr, let handler else {
            logger.error("Quick Access event handler registration failed with status \(handlerStatus)")
            return
        }

        var hotKey: EventHotKeyRef?
        let modifiers = UInt32(controlKey | optionKey | cmdKey)
        let identifier = EventHotKeyID(signature: Self.signature, id: 1)
        let hotKeyStatus = RegisterEventHotKey(UInt32(kVK_ANSI_V), modifiers, identifier, target,
                                               UInt32(kEventHotKeyExclusive), &hotKey)
        guard hotKeyStatus == noErr, let hotKey else {
            RemoveEventHandler(handler)
            logger.error("Quick Access shortcut registration failed with status \(hotKeyStatus)")
            return
        }
        registration = Registration(hotKey: hotKey, handler: handler)
    }

    private struct Registration {
        let hotKey: EventHotKeyRef
        let handler: EventHandlerRef
    }
}

struct QuickAccessRegistration: ViewModifier {
    @Environment(\.openWindow) private var openWindow
    let shortcut: GlobalVaultShortcut
    let model: VaultModel
    let enabled: Bool

    func body(content: Content) -> some View {
        content.onAppear { [openWindow, shortcut, model] in
            guard enabled else { return }
            shortcut.install {
                model.enforceIdleLock()
                openWindow(id: "vault")
                NSApp.activate()
                Task { @MainActor in
                    guard model.phase == .open, model.verification == nil else { return }
                    model.focusSearch()
                }
            }
        }
    }
}
