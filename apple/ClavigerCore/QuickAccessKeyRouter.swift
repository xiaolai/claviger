import Foundation

public struct QuickAccessKeyModifiers: OptionSet, Sendable, Equatable {
    public let rawValue: UInt

    public init(rawValue: UInt) {
        self.rawValue = rawValue
    }

    public static let command = QuickAccessKeyModifiers(rawValue: 1 << 0)
    public static let shift = QuickAccessKeyModifiers(rawValue: 1 << 1)
    public static let option = QuickAccessKeyModifiers(rawValue: 1 << 2)
    public static let control = QuickAccessKeyModifiers(rawValue: 1 << 3)
}

public enum QuickAccessKeyAction: Equatable, Sendable {
    case dismiss
    case moveDown
    case moveUp
    case submit
    case copyUsername
    case copyPassword
    case copyOTP
    case openInMainWindow
    case togglePeek
    case focusSearch
    case selectRow(Int)
}

public enum VaultWindowShortcutAction: Equatable, Sendable {
    case copyUsername
    case copyPassword
    case copyOTP
}

public enum QuickAccessKeyRouter {
    // Carbon virtual key codes (HIToolbox/Events.h)
    public static let keyCodeEscape: UInt16 = 53
    public static let keyCodeReturn: UInt16 = 36
    public static let keyCodeKeypadEnter: UInt16 = 76
    public static let keyCodeDownArrow: UInt16 = 125
    public static let keyCodeUpArrow: UInt16 = 126
    public static let keyCodeC: UInt16 = 8
    public static let keyCodeO: UInt16 = 31
    public static let keyCodeK: UInt16 = 40
    public static let keyCodeTab: UInt16 = 48

    public static func action(
        keyCode: UInt16,
        charactersIgnoringModifiers: String?,
        modifiers: QuickAccessKeyModifiers,
        hasTextSelection: Bool = false
    ) -> QuickAccessKeyAction? {
        if keyCode == keyCodeEscape {
            return .dismiss
        }

        let noActionModifiers = modifiers.intersection([.command, .option, .control]).isEmpty
        if noActionModifiers {
            switch keyCode {
            case keyCodeDownArrow:
                return .moveDown
            case keyCodeUpArrow:
                return .moveUp
            case keyCodeReturn, keyCodeKeypadEnter:
                return .submit
            case keyCodeTab where !modifiers.contains(.shift):
                return .togglePeek
            default:
                break
            }
        }

        let lower = charactersIgnoringModifiers?.lowercased()
        let isC = lower == "c" || keyCode == keyCodeC
        let isO = lower == "o" || keyCode == keyCodeO
        let isK = lower == "k" || keyCode == keyCodeK

        if isK, modifiers == [.command] {
            return .focusSearch
        }

        // ⌘1..9 direct row actions
        if modifiers == [.command],
           let ch = charactersIgnoringModifiers,
           ch.count == 1,
           let digit = Int(ch),
           (1...9).contains(digit) {
            return .selectRow(digit - 1)
        }

        if isC {
            if modifiers == [.command, .shift] {
                return .copyPassword
            }
            if modifiers == [.command, .option] {
                return .copyOTP
            }
            if modifiers == [.command] {
                return hasTextSelection ? nil : .copyUsername
            }
        }

        if isO, modifiers == [.command] {
            return .openInMainWindow
        }

        return nil
    }

    public static func vaultWindowAction(
        keyCode: UInt16,
        charactersIgnoringModifiers: String?,
        modifiers: QuickAccessKeyModifiers,
        isEditingText: Bool,
        hasTextSelection: Bool
    ) -> VaultWindowShortcutAction? {
        let lower = charactersIgnoringModifiers?.lowercased()
        let isC = lower == "c" || keyCode == keyCodeC
        guard isC else { return nil }

        if modifiers == [.command] {
            guard !isEditingText, !hasTextSelection else { return nil }
            return .copyUsername
        }
        if modifiers == [.command, .shift] {
            guard !isEditingText else { return nil }
            return .copyPassword
        }
        if modifiers == [.command, .option] {
            guard !isEditingText else { return nil }
            return .copyOTP
        }
        return nil
    }
}
