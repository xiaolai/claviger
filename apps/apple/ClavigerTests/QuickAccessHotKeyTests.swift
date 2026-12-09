import ClavigerCore
import Foundation
import Testing
#if os(macOS) && canImport(Carbon)
import Carbon.HIToolbox
#endif

@Test func carbonModifierMappingRoundTripsAllModifierCombinations() {
    #if os(macOS) && canImport(Carbon)
    #expect(QuickAccessCarbonModifiers.command == UInt32(cmdKey))
    #expect(QuickAccessCarbonModifiers.shift == UInt32(shiftKey))
    #expect(QuickAccessCarbonModifiers.option == UInt32(optionKey))
    #expect(QuickAccessCarbonModifiers.control == UInt32(controlKey))
    #endif

    let cases: [(QuickAccessKeyModifiers, UInt32, Bool)] = [
        ([], 0, false),
        ([.shift], QuickAccessCarbonModifiers.shift, false),
        ([.command], QuickAccessCarbonModifiers.command, true),
        ([.option], QuickAccessCarbonModifiers.option, true),
        ([.control], QuickAccessCarbonModifiers.control, true),
        ([.command, .shift], QuickAccessCarbonModifiers.command | QuickAccessCarbonModifiers.shift, true),
        ([.command, .option, .control], QuickAccessCarbonModifiers.command | QuickAccessCarbonModifiers.option | QuickAccessCarbonModifiers.control, true),
        ([.command, .shift, .option, .control], QuickAccessCarbonModifiers.supportedMask, true),
    ]

    for (mods, expectedCarbon, expectedPrimary) in cases {
        let mapped = QuickAccessHotKeyDescriptor.carbonModifiers(from: mods)
        #expect(mapped == expectedCarbon)
        #expect(QuickAccessHotKeyDescriptor.keyModifiers(from: mapped) == mods)
        #expect(QuickAccessHotKeyDescriptor.hasPrimaryModifier(mapped) == expectedPrimary)
    }

    // Unsupported high bits must be stripped on descriptor construction.
    let masked = QuickAccessHotKeyDescriptor(keyCode: 44, carbonModifiers: QuickAccessCarbonModifiers.command | 0xFFFF_0000)
    #expect(masked.carbonModifiers == QuickAccessCarbonModifiers.command)
}

@Test func hotKeyDescriptorMatchesLocalKeyMonitorWithoutFalsePositives() {
    // Cmd+/ (kVK_ANSI_Slash = 44)
    let cmdSlash = QuickAccessHotKeyDescriptor(keyCode: 44, modifiers: [.command])
    #expect(QuickAccessHotKeyDescriptor.matches(keyCode: 44, modifiers: [.command], descriptor: cmdSlash))
    #expect(!QuickAccessHotKeyDescriptor.matches(keyCode: 44, modifiers: [.command, .shift], descriptor: cmdSlash))
    #expect(!QuickAccessHotKeyDescriptor.matches(keyCode: 42, modifiers: [.command], descriptor: cmdSlash))
    #expect(!QuickAccessHotKeyDescriptor.matches(keyCode: 44, modifiers: [], descriptor: cmdSlash))

    // Cmd+\ (kVK_ANSI_Backslash = 42)
    let cmdBackslash = QuickAccessHotKeyDescriptor(keyCode: 42, modifiers: [.command])
    #expect(QuickAccessHotKeyDescriptor.matches(keyCode: 42, modifiers: [.command], descriptor: cmdBackslash))
    #expect(!QuickAccessHotKeyDescriptor.matches(keyCode: 44, modifiers: [.command], descriptor: cmdBackslash))
}

@Test func hotKeyTriggerGateEnforcesSingleFireAndBlocksReentrancy() {
    var gate = QuickAccessHotKeyTriggerGate(minIntervalNanoseconds: 80_000_000)
    var fireCount = 0

    // First trigger fires
    #expect(gate.trigger(nowNanoseconds: 1_000_000_000) { fireCount += 1 })
    #expect(fireCount == 1)

    // Duplicate trigger inside 80ms debounce window is suppressed (single-fire guarantee)
    #expect(!gate.trigger(nowNanoseconds: 1_020_000_000) { fireCount += 1 })
    #expect(!gate.trigger(nowNanoseconds: 1_079_999_999) { fireCount += 1 })
    #expect(fireCount == 1)

    // Trigger at/after 80ms fires again
    #expect(gate.trigger(nowNanoseconds: 1_080_000_000) { fireCount += 1 })
    #expect(fireCount == 2)

    // Re-entrant call while dispatching is blocked (without overlapping inout borrows)
    let started = gate.beginTrigger(nowNanoseconds: 2_000_000_000)
    #expect(started)
    fireCount += 1
    let reentrantAllowed = gate.beginTrigger(nowNanoseconds: 3_000_000_000)
    #expect(!reentrantAllowed)
    gate.endTrigger()
    #expect(fireCount == 3)

    // Reset clears debounce state
    gate.reset()
    #expect(gate.trigger(nowNanoseconds: 2_000_000_001) { fireCount += 1 })
    #expect(fireCount == 4)
}

@Test func secureEventInputPresentationAndFailClosedPolicy() {
    // External app holding Secure Event Input (password field) -> nonActivatingOverSecureInput
    #expect(QuickAccessPresentationPolicy.activationMode(
        secureEventInputEnabled: true,
        frontmostIsSelf: false
    ) == .nonActivatingOverSecureInput)

    // Normal username field / non-secure context -> activating
    #expect(QuickAccessPresentationPolicy.activationMode(
        secureEventInputEnabled: false,
        frontmostIsSelf: false
    ) == .activating)

    // Claviger itself is frontmost (e.g. its own SecureField) -> already active -> activating
    #expect(QuickAccessPresentationPolicy.activationMode(
        secureEventInputEnabled: true,
        frontmostIsSelf: true
    ) == .activating)

    // Escalation check when activating mode fails under Secure Event Input
    #expect(QuickAccessPresentationPolicy.shouldEscalateToNonActivating(
        isPresented: true,
        appIsActive: false,
        panelIsKeyWindow: false,
        secureEventInputEnabled: true
    ))
    #expect(!QuickAccessPresentationPolicy.shouldEscalateToNonActivating(
        isPresented: true,
        appIsActive: false,
        panelIsKeyWindow: false,
        secureEventInputEnabled: false
    ))
    #expect(!QuickAccessPresentationPolicy.shouldEscalateToNonActivating(
        isPresented: true,
        appIsActive: true,
        panelIsKeyWindow: true,
        secureEventInputEnabled: true
    ))

    // Fail-closed security guard in nonActivatingOverSecureInput mode:
    // allows key panel over password field when visible + key, still fails closed if unfocused or hidden.
    #expect(!QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true,
        panelVisible: true,
        appIsActive: false,
        panelIsKeyWindow: true,
        allowsNonActivatingKeyWindow: true
    ))
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true,
        panelVisible: true,
        appIsActive: false,
        panelIsKeyWindow: false,
        allowsNonActivatingKeyWindow: true
    ))
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true,
        panelVisible: false,
        appIsActive: true,
        panelIsKeyWindow: false,
        allowsNonActivatingKeyWindow: true
    ))
}

#if os(macOS) && canImport(Carbon)
@MainActor
private final class MockHotKeyBackend: QuickAccessHotKeyBackend {
    var nextHandlerTokenBits: Int = 0x1000
    var nextHotKeyTokenBits: Int = 0x2000
    var installStatus: OSStatus = noErr
    var registerStatus: OSStatus = noErr

    var activeHandlers: [OpaquePointer: @MainActor () -> Void] = [:]
    var activeHotKeys: [OpaquePointer: (keyCode: UInt32, mods: UInt32, sig: UInt32, id: UInt32)] = [:]
    var removedHandlerCount = 0
    var unregisteredHotKeyCount = 0

    func installHandler(
        signature: UInt32,
        hotKeyID: UInt32,
        onPressed: @escaping @MainActor () -> Void
    ) -> Result<OpaquePointer, QuickAccessHotKeyError> {
        guard installStatus == noErr else { return .failure(QuickAccessHotKeyError(status: installStatus)) }
        nextHandlerTokenBits += 8
        let token = OpaquePointer(bitPattern: nextHandlerTokenBits)!
        activeHandlers[token] = onPressed
        return .success(token)
    }

    func removeHandler(_ token: OpaquePointer) {
        activeHandlers.removeValue(forKey: token)
        removedHandlerCount += 1
    }

    func registerHotKey(
        keyCode: UInt32,
        carbonModifiers: UInt32,
        signature: UInt32,
        hotKeyID: UInt32
    ) -> Result<OpaquePointer, QuickAccessHotKeyError> {
        guard registerStatus == noErr else { return .failure(QuickAccessHotKeyError(status: registerStatus)) }
        nextHotKeyTokenBits += 8
        let token = OpaquePointer(bitPattern: nextHotKeyTokenBits)!
        activeHotKeys[token] = (keyCode, carbonModifiers, signature, hotKeyID)
        return .success(token)
    }

    func unregisterHotKey(_ token: OpaquePointer) {
        activeHotKeys.removeValue(forKey: token)
        unregisteredHotKeyCount += 1
    }

    func simulateHotKeyPress() {
        for callback in activeHandlers.values {
            callback()
        }
    }
}

@MainActor
@Test func carbonHotKeyRegistrarLifecycleReplacementFailureCleanupAndSingleFire() {
    let backend = MockHotKeyBackend()
    var nowNs: UInt64 = 1_000_000_000
    var fireCount = 0

    do {
        let registrar = QuickAccessCarbonHotKeyRegistrar(
            backend: backend,
            debounceNanoseconds: 80_000_000,
            clockNanoseconds: { nowNs }
        )

        // Reject shortcuts with no primary modifier (e.g., plain Shift+/)
        let noPrimary = QuickAccessHotKeyDescriptor(keyCode: UInt32(kVK_ANSI_Slash), modifiers: [.shift])
        #expect(registrar.register(noPrimary) { fireCount += 1 } == OSStatus(paramErr))
        #expect(!registrar.isRegistered)
        #expect(backend.activeHandlers.isEmpty)
        #expect(backend.activeHotKeys.isEmpty)

        // Register Cmd+/
        let cmdSlash = QuickAccessHotKeyDescriptor(keyCode: UInt32(kVK_ANSI_Slash), modifiers: [.command])
        #expect(registrar.register(cmdSlash) { fireCount += 1 } == noErr)
        #expect(registrar.isRegistered)
        #expect(registrar.registeredDescriptor == cmdSlash)
        #expect(backend.activeHandlers.count == 1)
        #expect(backend.activeHotKeys.count == 1)
        #expect(backend.activeHotKeys.values.first?.keyCode == UInt32(kVK_ANSI_Slash))
        #expect(backend.activeHotKeys.values.first?.mods == UInt32(cmdKey))

        // Rapid double-press fires only once (single-fire)
        backend.simulateHotKeyPress()
        nowNs += 15_000_000 // +15ms
        backend.simulateHotKeyPress()
        #expect(fireCount == 1)

        // Subsequent press after debounce window fires again
        nowNs += 100_000_000 // +100ms
        backend.simulateHotKeyPress()
        #expect(fireCount == 2)

        // Replacing with Cmd+\ cleanly unregisters previous hotkey + handler before registering new one
        let cmdBackslash = QuickAccessHotKeyDescriptor(keyCode: UInt32(kVK_ANSI_Backslash), modifiers: [.command])
        #expect(registrar.register(cmdBackslash) { fireCount += 1 } == noErr)
        #expect(backend.unregisteredHotKeyCount == 1)
        #expect(backend.removedHandlerCount == 1)
        #expect(backend.activeHotKeys.count == 1)
        #expect(backend.activeHotKeys.values.first?.keyCode == UInt32(kVK_ANSI_Backslash))

        // Failed RegisterEventHotKey rolls back newly installed EventHandlerRef (zero leak)
        backend.registerStatus = OSStatus(eventHotKeyExistsErr)
        #expect(registrar.register(cmdSlash) { fireCount += 1 } == OSStatus(eventHotKeyExistsErr))
        #expect(!registrar.isRegistered)
        #expect(backend.activeHandlers.isEmpty)
        #expect(backend.activeHotKeys.isEmpty)

        // Re-register cleanly and verify deinit tears down automatically
        backend.registerStatus = noErr
        #expect(registrar.register(cmdSlash) { fireCount += 1 } == noErr)
        #expect(backend.activeHandlers.count == 1)
        #expect(backend.activeHotKeys.count == 1)
    }

    // After registrar leaves scope, deinit must have cleaned up both Carbon handles.
    #expect(backend.activeHandlers.isEmpty)
    #expect(backend.activeHotKeys.isEmpty)
}

@MainActor
@Test func liveCarbonRegisterEventHotKeyRoundTripOnMacOS() {
    let registrar = QuickAccessCarbonHotKeyRegistrar(
        signature: 0x434C5654, // 'CLVT' test signature
        hotKeyID: 99
    )
    // Use an unobtrusive F18 + Cmd+Opt+Ctrl combination so it never collides with user shortcuts.
    let descriptor = QuickAccessHotKeyDescriptor(
        keyCode: UInt32(kVK_F18),
        modifiers: [.command, .option, .control]
    )
    let status = registrar.register(descriptor) {}
    #expect(status == noErr)
    #expect(registrar.isRegistered)
    #expect(registrar.registeredDescriptor == descriptor)

    registrar.unregister()
    #expect(!registrar.isRegistered)
    #expect(registrar.registeredDescriptor == nil)
}
#endif
