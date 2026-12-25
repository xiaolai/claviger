import AppKit
import Carbon.HIToolbox
import ClavigerCore
import Foundation
import Observation
import SpinaGenerated

struct QuickAccessShortcut: Equatable, Sendable {
    let keyCode: UInt32
    let modifiers: UInt32

    static let defaultShortcut = QuickAccessShortcut(
        keyCode: UInt32(kVK_ANSI_Backslash),
        modifiers: QuickAccessCarbonModifiers.command
    )

    var hotKeyDescriptor: QuickAccessHotKeyDescriptor {
        QuickAccessHotKeyDescriptor(keyCode: keyCode, carbonModifiers: modifiers)
    }

    var displayString: String {
        var out = ""
        if (modifiers & QuickAccessCarbonModifiers.control) != 0 { out += "⌃" }
        if (modifiers & QuickAccessCarbonModifiers.option) != 0 { out += "⌥" }
        if (modifiers & QuickAccessCarbonModifiers.shift) != 0 { out += "⇧" }
        if (modifiers & QuickAccessCarbonModifiers.command) != 0 { out += "⌘" }
        out += Self.keyLabel(for: Int(keyCode))
        return out
    }

    static func from(event: NSEvent) -> QuickAccessShortcut? {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        var keyModifiers: QuickAccessKeyModifiers = []
        if flags.contains(.command) { keyModifiers.insert(.command) }
        if flags.contains(.shift) { keyModifiers.insert(.shift) }
        if flags.contains(.option) { keyModifiers.insert(.option) }
        if flags.contains(.control) { keyModifiers.insert(.control) }
        let carbon = QuickAccessHotKeyDescriptor.carbonModifiers(from: keyModifiers)
        guard QuickAccessHotKeyDescriptor.hasPrimaryModifier(carbon) else { return nil }
        return QuickAccessShortcut(keyCode: UInt32(event.keyCode), modifiers: carbon)
    }

    private static func keyLabel(for keyCode: Int) -> String {
        switch keyCode {
        case kVK_Space: return "Space"
        case kVK_ANSI_Backslash: return "\\"
        case kVK_ANSI_Slash: return "/"
        case kVK_ANSI_Minus: return "-"
        case kVK_ANSI_Equal: return "="
        case kVK_ANSI_LeftBracket: return "["
        case kVK_ANSI_RightBracket: return "]"
        case kVK_ANSI_Semicolon: return ";"
        case kVK_ANSI_Quote: return "'"
        case kVK_ANSI_Comma: return ","
        case kVK_ANSI_Period: return "."
        case kVK_ANSI_Grave: return "`"
        case kVK_Return: return "⏎"
        case kVK_Tab: return "⇥"
        case kVK_Delete: return "⌫"
        case kVK_ANSI_A: return "A"
        case kVK_ANSI_B: return "B"
        case kVK_ANSI_C: return "C"
        case kVK_ANSI_D: return "D"
        case kVK_ANSI_E: return "E"
        case kVK_ANSI_F: return "F"
        case kVK_ANSI_G: return "G"
        case kVK_ANSI_H: return "H"
        case kVK_ANSI_I: return "I"
        case kVK_ANSI_J: return "J"
        case kVK_ANSI_K: return "K"
        case kVK_ANSI_L: return "L"
        case kVK_ANSI_M: return "M"
        case kVK_ANSI_N: return "N"
        case kVK_ANSI_O: return "O"
        case kVK_ANSI_P: return "P"
        case kVK_ANSI_Q: return "Q"
        case kVK_ANSI_R: return "R"
        case kVK_ANSI_S: return "S"
        case kVK_ANSI_T: return "T"
        case kVK_ANSI_U: return "U"
        case kVK_ANSI_V: return "V"
        case kVK_ANSI_W: return "W"
        case kVK_ANSI_X: return "X"
        case kVK_ANSI_Y: return "Y"
        case kVK_ANSI_Z: return "Z"
        case kVK_ANSI_0: return "0"
        case kVK_ANSI_1: return "1"
        case kVK_ANSI_2: return "2"
        case kVK_ANSI_3: return "3"
        case kVK_ANSI_4: return "4"
        case kVK_ANSI_5: return "5"
        case kVK_ANSI_6: return "6"
        case kVK_ANSI_7: return "7"
        case kVK_ANSI_8: return "8"
        case kVK_ANSI_9: return "9"
        default: return "Key(\(keyCode))"
        }
    }
}

@Observable @MainActor
final class ClavigerPreferences {
    static let shared = ClavigerPreferences()

    private let defaults = UserDefaults.standard

    var keepRunningInMenuBar: Bool {
        didSet { defaults.set(keepRunningInMenuBar, forKey: "pref.keepRunningInMenuBar") }
    }
    var quickAccessEnabled: Bool {
        didSet { defaults.set(quickAccessEnabled, forKey: "pref.quickAccessEnabled") }
    }
    var quickAccessAutoPaste: Bool {
        didSet {
            #if CLAVIGER_APP_STORE
            if quickAccessAutoPaste { quickAccessAutoPaste = false }
            #else
            defaults.set(quickAccessAutoPaste, forKey: "pref.quickAccessAutoPaste")
            #endif
        }
    }
    var quickAccessKeyCode: UInt32 {
        didSet { defaults.set(Int(quickAccessKeyCode), forKey: "pref.quickAccessKeyCode") }
    }
    var quickAccessModifiers: UInt32 {
        didSet { defaults.set(Int(quickAccessModifiers), forKey: "pref.quickAccessModifiers") }
    }
    var quickAccessShortcut: QuickAccessShortcut {
        get { QuickAccessShortcut(keyCode: quickAccessKeyCode, modifiers: quickAccessModifiers) }
        set {
            quickAccessKeyCode = newValue.keyCode
            quickAccessModifiers = newValue.modifiers
        }
    }
    /// Seconds before auto-lock. 0 = Immediate, -1 = Never, default 300 (5m).
    var autoLockSeconds: Int {
        didSet { defaults.set(autoLockSeconds, forKey: "pref.autoLockSeconds") }
    }
    var lockOnSleep: Bool {
        didSet { defaults.set(lockOnSleep, forKey: "pref.lockOnSleep") }
    }
    var lockOnScreenLock: Bool {
        didSet { defaults.set(lockOnScreenLock, forKey: "pref.lockOnScreenLock") }
    }
    var lockOnFold: Bool {
        didSet { defaults.set(lockOnFold, forKey: "pref.lockOnFold") }
    }
    /// Whether Claviger automatically prompts Touch ID when locked and frontmost. Default false.
    var autoPromptTouchID: Bool {
        didSet { defaults.set(autoPromptTouchID, forKey: "pref.autoPromptTouchID") }
    }
    /// Seconds before clipboard auto-clear. 0 = Never, default 30.
    var clipboardClearSeconds: Int {
        didSet { defaults.set(clipboardClearSeconds, forKey: "pref.clipboardClearSeconds") }
    }
    /// Reveal masked secret fields on pointer hover (after 120 ms intent delay). Default true.
    var revealSecretsOnHover: Bool {
        didSet { defaults.set(revealSecretsOnHover, forKey: "pref.revealSecretsOnHover") }
    }
    /// Bitwarden URI match detection: 0 = Base Domain, 1 = Host, 3 = Exact.
    var defaultURIMatch: Int {
        didSet { defaults.set(defaultURIMatch, forKey: "pref.defaultURIMatch") }
    }

    // Password Generator defaults
    var genLength: Int {
        didSet { defaults.set(genLength, forKey: "pref.genLength") }
    }
    var genUppercase: Bool {
        didSet { defaults.set(genUppercase, forKey: "pref.genUppercase") }
    }
    var genLowercase: Bool {
        didSet { defaults.set(genLowercase, forKey: "pref.genLowercase") }
    }
    var genDigits: Bool {
        didSet { defaults.set(genDigits, forKey: "pref.genDigits") }
    }
    var genSymbols: Bool {
        didSet { defaults.set(genSymbols, forKey: "pref.genSymbols") }
    }
    var genAvoidAmbiguous: Bool {
        didSet { defaults.set(genAvoidAmbiguous, forKey: "pref.genAvoidAmbiguous") }
    }
    var genPassphraseWords: Int {
        didSet { defaults.set(genPassphraseWords, forKey: "pref.genPassphraseWords") }
    }
    var genPassphraseSeparator: String {
        didSet { defaults.set(genPassphraseSeparator, forKey: "pref.genPassphraseSeparator") }
    }
    var genPassphraseCapitalize: Bool {
        didSet { defaults.set(genPassphraseCapitalize, forKey: "pref.genPassphraseCapitalize") }
    }

    private init() {
        keepRunningInMenuBar = defaults.object(forKey: "pref.keepRunningInMenuBar") as? Bool ?? true
        quickAccessEnabled = defaults.object(forKey: "pref.quickAccessEnabled") as? Bool ?? SpinaDefaults.quickAccessEnabled
        #if CLAVIGER_APP_STORE
        quickAccessAutoPaste = false
        #else
        quickAccessAutoPaste = defaults.object(forKey: "pref.quickAccessAutoPaste") as? Bool ?? false
        #endif
        if let savedCode = defaults.object(forKey: "pref.quickAccessKeyCode") as? Int,
           let savedMods = defaults.object(forKey: "pref.quickAccessModifiers") as? Int,
           savedMods != 0 {
            quickAccessKeyCode = UInt32(savedCode)
            quickAccessModifiers = UInt32(savedMods)
        } else {
            quickAccessKeyCode = QuickAccessShortcut.defaultShortcut.keyCode
            quickAccessModifiers = QuickAccessShortcut.defaultShortcut.modifiers
        }
        autoLockSeconds = defaults.object(forKey: "pref.autoLockSeconds") as? Int ?? 300
        lockOnSleep = defaults.object(forKey: "pref.lockOnSleep") as? Bool ?? true
        lockOnScreenLock = defaults.object(forKey: "pref.lockOnScreenLock") as? Bool ?? true
        lockOnFold = defaults.object(forKey: "pref.lockOnFold") as? Bool ?? SpinaDefaults.lockOnFold
        autoPromptTouchID = defaults.object(forKey: "pref.autoPromptTouchID") as? Bool ?? false
        clipboardClearSeconds = defaults.object(forKey: "pref.clipboardClearSeconds") as? Int ?? SpinaDefaults.clipboardClearSeconds
        revealSecretsOnHover = defaults.object(forKey: "pref.revealSecretsOnHover") as? Bool ?? true
        defaultURIMatch = defaults.object(forKey: "pref.defaultURIMatch") as? Int ?? 0

        let savedLen = defaults.integer(forKey: "pref.genLength")
        genLength = (8...128).contains(savedLen) ? savedLen : SpinaDefaults.passwordDefaultLength
        genUppercase = defaults.object(forKey: "pref.genUppercase") as? Bool ?? true
        genLowercase = defaults.object(forKey: "pref.genLowercase") as? Bool ?? true
        genDigits = defaults.object(forKey: "pref.genDigits") as? Bool ?? true
        genSymbols = defaults.object(forKey: "pref.genSymbols") as? Bool ?? SpinaDefaults.passwordIncludeSymbols
        genAvoidAmbiguous = defaults.bool(forKey: "pref.genAvoidAmbiguous")

        let savedWords = defaults.integer(forKey: "pref.genPassphraseWords")
        genPassphraseWords = PassphraseOptions.wordCounts.contains(savedWords) ? savedWords : 6
        genPassphraseSeparator = defaults.string(forKey: "pref.genPassphraseSeparator") ?? "-"
        genPassphraseCapitalize = defaults.bool(forKey: "pref.genPassphraseCapitalize")
    }

    var passwordOptions: PasswordOptions {
        var opts = PasswordOptions(length: genLength)
        opts.uppercase = genUppercase
        opts.lowercase = genLowercase
        opts.digits = genDigits
        opts.symbols = genSymbols
        opts.avoidAmbiguous = genAvoidAmbiguous
        return opts
    }

    var passphraseOptions: PassphraseOptions {
        PassphraseOptions(words: genPassphraseWords, separator: genPassphraseSeparator, capitalize: genPassphraseCapitalize)
    }
}
