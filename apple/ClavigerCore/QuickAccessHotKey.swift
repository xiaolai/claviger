import Foundation
#if os(macOS) && canImport(Carbon)
import Carbon.HIToolbox
#endif

/// Platform-independent Carbon modifier bitmask constants matching `<Carbon/HIToolbox/Events.h>`.
public enum QuickAccessCarbonModifiers {
    public static let command: UInt32 = 0x0100   // cmdKey
    public static let shift: UInt32 = 0x0200     // shiftKey
    public static let option: UInt32 = 0x0800    // optionKey
    public static let control: UInt32 = 0x1000   // controlKey
    public static let supportedMask: UInt32 = command | shift | option | control
}

/// Platform-independent descriptor for the customizable Quick Access global hotkey.
public struct QuickAccessHotKeyDescriptor: Equatable, Hashable, Sendable {
    public static let defaultSignature: UInt32 = 0x434C5651 // 'CLVQ'
    public static let defaultHotKeyID: UInt32 = 1

    public let keyCode: UInt32
    public let carbonModifiers: UInt32

    public init(keyCode: UInt32, carbonModifiers: UInt32) {
        self.keyCode = keyCode
        self.carbonModifiers = carbonModifiers & QuickAccessCarbonModifiers.supportedMask
    }

    public init(keyCode: UInt32, modifiers: QuickAccessKeyModifiers) {
        self.init(keyCode: keyCode, carbonModifiers: Self.carbonModifiers(from: modifiers))
    }

    /// Maps `QuickAccessKeyModifiers` (AppKit/Swift modifier flags) to Carbon `RegisterEventHotKey` modifier bits.
    public static func carbonModifiers(from modifiers: QuickAccessKeyModifiers) -> UInt32 {
        var carbon: UInt32 = 0
        if modifiers.contains(.command) { carbon |= QuickAccessCarbonModifiers.command }
        if modifiers.contains(.shift) { carbon |= QuickAccessCarbonModifiers.shift }
        if modifiers.contains(.option) { carbon |= QuickAccessCarbonModifiers.option }
        if modifiers.contains(.control) { carbon |= QuickAccessCarbonModifiers.control }
        return carbon
    }

    /// Maps Carbon `RegisterEventHotKey` modifier bits back to `QuickAccessKeyModifiers`.
    public static func keyModifiers(from carbonModifiers: UInt32) -> QuickAccessKeyModifiers {
        var modifiers: QuickAccessKeyModifiers = []
        if (carbonModifiers & QuickAccessCarbonModifiers.command) != 0 { modifiers.insert(.command) }
        if (carbonModifiers & QuickAccessCarbonModifiers.shift) != 0 { modifiers.insert(.shift) }
        if (carbonModifiers & QuickAccessCarbonModifiers.option) != 0 { modifiers.insert(.option) }
        if (carbonModifiers & QuickAccessCarbonModifiers.control) != 0 { modifiers.insert(.control) }
        return modifiers
    }

    /// Requires at least one primary modifier (Command, Option, or Control) to avoid stealing plain typing.
    public static func hasPrimaryModifier(_ carbonModifiers: UInt32) -> Bool {
        let primaryMask = QuickAccessCarbonModifiers.command
            | QuickAccessCarbonModifiers.option
            | QuickAccessCarbonModifiers.control
        return (carbonModifiers & primaryMask) != 0
    }

    /// Returns true if an in-app keyDown event matches the registered global hotkey,
    /// allowing local key monitors to yield and avoid double-firing.
    public static func matches(
        keyCode: UInt16,
        modifiers: QuickAccessKeyModifiers,
        descriptor: QuickAccessHotKeyDescriptor
    ) -> Bool {
        UInt32(keyCode) == descriptor.keyCode
            && carbonModifiers(from: modifiers) == descriptor.carbonModifiers
    }
}

/// Guards hotkey dispatch against rapid duplicate triggers (e.g. local + Carbon coexistence) and re-entrancy.
public struct QuickAccessHotKeyTriggerGate: Sendable {
    public let minIntervalNanoseconds: UInt64
    private var lastTriggerNanoseconds: UInt64?
    private var isDispatching: Bool = false

    public init(minIntervalNanoseconds: UInt64 = 80_000_000) {
        self.minIntervalNanoseconds = minIntervalNanoseconds
    }

    /// Acquires the single-fire gate for `nowNanoseconds`. Returns `false` if already dispatching
    /// (re-entrant) or within the debounce window. Callers that receive `true` must pair with `endTrigger()`.
    public mutating func beginTrigger(nowNanoseconds: UInt64) -> Bool {
        guard !isDispatching else { return false }
        if let last = lastTriggerNanoseconds,
           nowNanoseconds >= last,
           nowNanoseconds - last < minIntervalNanoseconds {
            return false
        }
        lastTriggerNanoseconds = nowNanoseconds
        isDispatching = true
        return true
    }

    public mutating func endTrigger() {
        isDispatching = false
    }

    /// Convenience wrapper for non-reentrant callers.
    @discardableResult
    public mutating func trigger(nowNanoseconds: UInt64, action: () -> Void) -> Bool {
        guard beginTrigger(nowNanoseconds: nowNanoseconds) else { return false }
        defer { endTrigger() }
        action()
        return true
    }

    public mutating func reset() {
        lastTriggerNanoseconds = nil
        isDispatching = false
    }
}

#if os(macOS) && canImport(Carbon)
public struct QuickAccessHotKeyError: Error, Equatable, Sendable {
    public let status: OSStatus

    public init(status: OSStatus) {
        self.status = status
    }
}

/// Abstraction over Carbon HIToolbox hotkey registration to enable deterministic unit testing
/// alongside live `RegisterEventHotKey` / `InstallApplicationEventHandler` verification.
@MainActor
public protocol QuickAccessHotKeyBackend: AnyObject {
    func installHandler(
        signature: UInt32,
        hotKeyID: UInt32,
        onPressed: @escaping @MainActor () -> Void
    ) -> Result<OpaquePointer, QuickAccessHotKeyError>

    func removeHandler(_ token: OpaquePointer)

    func registerHotKey(
        keyCode: UInt32,
        carbonModifiers: UInt32,
        signature: UInt32,
        hotKeyID: UInt32
    ) -> Result<OpaquePointer, QuickAccessHotKeyError>

    func unregisterHotKey(_ token: OpaquePointer)
}

/// Production Carbon HIToolbox backend using `InstallApplicationEventHandler` and `RegisterEventHotKey`.
/// Carbon hotkeys are dispatched directly by macOS WindowServer even while `IsSecureEventInputEnabled() == true`
/// (e.g., when focus is inside a password field such as `NSSecureTextField` or browser `<input type="password">`).
@MainActor
public final class CarbonHIToolboxHotKeyBackend: QuickAccessHotKeyBackend {
    private final class HandlerBox {
        let signature: OSType
        let hotKeyID: UInt32
        let onPressed: @MainActor () -> Void

        init(signature: OSType, hotKeyID: UInt32, onPressed: @escaping @MainActor () -> Void) {
            self.signature = signature
            self.hotKeyID = hotKeyID
            self.onPressed = onPressed
        }
    }

    private final class InstalledHandler {
        let handlerRef: EventHandlerRef
        let boxPtr: UnsafeMutableRawPointer

        init(handlerRef: EventHandlerRef, boxPtr: UnsafeMutableRawPointer) {
            self.handlerRef = handlerRef
            self.boxPtr = boxPtr
        }
    }

    public init() {}

    public func installHandler(
        signature: UInt32,
        hotKeyID: UInt32,
        onPressed: @escaping @MainActor () -> Void
    ) -> Result<OpaquePointer, QuickAccessHotKeyError> {
        var eventType = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )
        let box = HandlerBox(signature: OSType(signature), hotKeyID: hotKeyID, onPressed: onPressed)
        let boxPtr = Unmanaged.passRetained(box).toOpaque()
        var handlerRef: EventHandlerRef?
        let status = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, event, userData -> OSStatus in
                guard let event, let userData else { return OSStatus(eventNotHandledErr) }
                var receivedID = EventHotKeyID()
                let paramStatus = GetEventParameter(
                    event,
                    EventParamName(kEventParamDirectObject),
                    EventParamType(typeEventHotKeyID),
                    nil,
                    MemoryLayout<EventHotKeyID>.size,
                    nil,
                    &receivedID
                )
                let box = Unmanaged<HandlerBox>.fromOpaque(userData).takeUnretainedValue()
                guard paramStatus == noErr,
                      receivedID.signature == box.signature,
                      receivedID.id == box.hotKeyID else {
                    return OSStatus(eventNotHandledErr)
                }
                MainActor.assumeIsolated {
                    box.onPressed()
                }
                return noErr
            },
            1,
            &eventType,
            boxPtr,
            &handlerRef
        )
        guard status == noErr, let handlerRef else {
            Unmanaged<HandlerBox>.fromOpaque(boxPtr).release()
            return .failure(QuickAccessHotKeyError(status: status == noErr ? OSStatus(paramErr) : status))
        }
        let installed = InstalledHandler(handlerRef: handlerRef, boxPtr: boxPtr)
        return .success(OpaquePointer(Unmanaged.passRetained(installed).toOpaque()))
    }

    public func removeHandler(_ token: OpaquePointer) {
        let installed = Unmanaged<InstalledHandler>.fromOpaque(UnsafeRawPointer(token)).takeRetainedValue()
        RemoveEventHandler(installed.handlerRef)
        Unmanaged<HandlerBox>.fromOpaque(installed.boxPtr).release()
    }

    public func registerHotKey(
        keyCode: UInt32,
        carbonModifiers: UInt32,
        signature: UInt32,
        hotKeyID: UInt32
    ) -> Result<OpaquePointer, QuickAccessHotKeyError> {
        var hotKeyRef: EventHotKeyRef?
        let identifier = EventHotKeyID(signature: OSType(signature), id: hotKeyID)
        let status = RegisterEventHotKey(
            keyCode,
            carbonModifiers,
            identifier,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
        guard status == noErr, let hotKeyRef else {
            return .failure(QuickAccessHotKeyError(status: status == noErr ? OSStatus(paramErr) : status))
        }
        return .success(hotKeyRef)
    }

    public func unregisterHotKey(_ token: OpaquePointer) {
        UnregisterEventHotKey(token)
    }
}

/// Manages registration, replacement, single-fire dispatch, and leak-free teardown of the Quick Access Carbon hotkey.
@MainActor
public final class QuickAccessCarbonHotKeyRegistrar {
    private final class CleanupBox: @unchecked Sendable {
        var backend: any QuickAccessHotKeyBackend
        var handlerToken: OpaquePointer?
        var hotKeyToken: OpaquePointer?

        init(backend: any QuickAccessHotKeyBackend) {
            self.backend = backend
        }
    }

    private let cleanupBox: CleanupBox
    private let signature: UInt32
    private let hotKeyID: UInt32
    private let clockNanoseconds: () -> UInt64
    private var triggerGate: QuickAccessHotKeyTriggerGate
    public private(set) var registeredDescriptor: QuickAccessHotKeyDescriptor?
    public private(set) var lastStatus: OSStatus = noErr

    public var isRegistered: Bool {
        cleanupBox.hotKeyToken != nil && cleanupBox.handlerToken != nil && registeredDescriptor != nil
    }

    public init(
        backend: (any QuickAccessHotKeyBackend)? = nil,
        signature: UInt32 = QuickAccessHotKeyDescriptor.defaultSignature,
        hotKeyID: UInt32 = QuickAccessHotKeyDescriptor.defaultHotKeyID,
        debounceNanoseconds: UInt64 = 80_000_000,
        clockNanoseconds: @escaping () -> UInt64 = { DispatchTime.now().uptimeNanoseconds }
    ) {
        self.cleanupBox = CleanupBox(backend: backend ?? CarbonHIToolboxHotKeyBackend())
        self.signature = signature
        self.hotKeyID = hotKeyID
        self.triggerGate = QuickAccessHotKeyTriggerGate(minIntervalNanoseconds: debounceNanoseconds)
        self.clockNanoseconds = clockNanoseconds
    }

    deinit {
        let box = cleanupBox
        let performCleanup: @MainActor () -> Void = {
            if let hotKeyToken = box.hotKeyToken {
                box.backend.unregisterHotKey(hotKeyToken)
                box.hotKeyToken = nil
            }
            if let handlerToken = box.handlerToken {
                box.backend.removeHandler(handlerToken)
                box.handlerToken = nil
            }
        }
        if Thread.isMainThread {
            MainActor.assumeIsolated {
                performCleanup()
            }
        } else {
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    performCleanup()
                }
            }
        }
    }

    @discardableResult
    public func register(
        _ descriptor: QuickAccessHotKeyDescriptor,
        onPressed: @escaping @MainActor () -> Void
    ) -> OSStatus {
        unregister()
        guard QuickAccessHotKeyDescriptor.hasPrimaryModifier(descriptor.carbonModifiers) else {
            lastStatus = OSStatus(paramErr)
            return lastStatus
        }

        let handlerResult = cleanupBox.backend.installHandler(
            signature: signature,
            hotKeyID: hotKeyID
        ) { [weak self] in
            guard let self else { return }
            self.dispatchIfAllowed(onPressed)
        }

        let installedHandler: OpaquePointer
        switch handlerResult {
        case .success(let token):
            installedHandler = token
        case .failure(let error):
            lastStatus = error.status
            return error.status
        }

        let hotKeyResult = cleanupBox.backend.registerHotKey(
            keyCode: descriptor.keyCode,
            carbonModifiers: descriptor.carbonModifiers,
            signature: signature,
            hotKeyID: hotKeyID
        )

        switch hotKeyResult {
        case .success(let token):
            cleanupBox.handlerToken = installedHandler
            cleanupBox.hotKeyToken = token
            registeredDescriptor = descriptor
            lastStatus = noErr
            return noErr
        case .failure(let error):
            cleanupBox.backend.removeHandler(installedHandler)
            lastStatus = error.status
            return error.status
        }
    }

    public func unregister() {
        if let hotKeyToken = cleanupBox.hotKeyToken {
            cleanupBox.backend.unregisterHotKey(hotKeyToken)
            cleanupBox.hotKeyToken = nil
        }
        if let handlerToken = cleanupBox.handlerToken {
            cleanupBox.backend.removeHandler(handlerToken)
            cleanupBox.handlerToken = nil
        }
        registeredDescriptor = nil
        triggerGate.reset()
    }

    private func dispatchIfAllowed(_ onPressed: @MainActor () -> Void) {
        guard triggerGate.beginTrigger(nowNanoseconds: clockNanoseconds()) else { return }
        defer { triggerGate.endTrigger() }
        onPressed()
    }
}
#endif
