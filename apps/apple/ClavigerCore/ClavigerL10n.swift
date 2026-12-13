import Foundation
import Observation
import os
#if canImport(SwiftUI)
import SwiftUI
#endif

public enum ClavigerLanguage: String, CaseIterable, Identifiable, Sendable {
    case system = "system"
    case en = "en"
    case zhHans = "zh-Hans"
    case zhHant = "zh-Hant"
    case ja = "ja"
    case ko = "ko"
    case de = "de"
    case fr = "fr"
    case es = "es"
    case ptBR = "pt-BR"
    case it = "it"
    case ru = "ru"
    case nl = "nl"
    case pl = "pl"
    case tr = "tr"
    case uk = "uk"
    case vi = "vi"
    case id = "id"
    case th = "th"
    case hi = "hi"
    case sv = "sv"
    case ar = "ar"
    case he = "he"

    public var id: String { rawValue }

    public static let supportedLocales: [ClavigerLanguage] = [
        .en, .zhHans, .zhHant, .ja, .ko, .de, .fr, .es,
        .ptBR, .it, .ru, .nl, .pl, .tr, .uk, .vi, .id, .th, .hi, .sv,
        .ar, .he,
    ]

    public static let supportedLocaleCodes: [String] = supportedLocales.map(\.rawValue)

    /// Returns `true` strictly for right-to-left locales (`ar`, `he`).
    public var isRTL: Bool {
        switch self {
        case .ar, .he:
            return true
        case .system:
            return ClavigerL10n.effectiveLanguage().isRTL
        default:
            return false
        }
    }

    /// Native display name shown in the language picker.
    /// `.system` resolves to the localized "System Default" label.
    public var displayName: String {
        switch self {
        case .system: return ClavigerL10n.string("settings.language.system")
        case .en: return "English"
        case .zhHans: return "简体中文"
        case .zhHant: return "繁體中文"
        case .ja: return "日本語"
        case .ko: return "한국어"
        case .de: return "Deutsch"
        case .fr: return "Français"
        case .es: return "Español"
        case .ptBR: return "Português (Brasil)"
        case .it: return "Italiano"
        case .ru: return "Русский"
        case .nl: return "Nederlands"
        case .pl: return "Polski"
        case .tr: return "Türkçe"
        case .uk: return "Українська"
        case .vi: return "Tiếng Việt"
        case .id: return "Bahasa Indonesia"
        case .th: return "ไทย"
        case .hi: return "हिन्दी"
        case .sv: return "Svenska"
        case .ar: return "العربية"
        case .he: return "עברית"
        }
    }

    /// Maps an arbitrary BCP-47 / Apple language tag (e.g. "zh-Hant-TW", "pt-PT", "ar-SA", "iw-IL")
    /// to one of the 22 canonical locales, defaulting to `.en`.
    public static func resolve(fromPreferredLanguages preferred: [String]) -> ClavigerLanguage {
        for raw in preferred {
            if let matched = match(tag: raw) {
                return matched
            }
        }
        return .en
    }

    public static func match(tag raw: String) -> ClavigerLanguage? {
        let normalized = raw.replacingOccurrences(of: "_", with: "-").lowercased()
        if normalized == "zh-hans" || normalized.hasPrefix("zh-hans-") || normalized == "zh-cn" || normalized == "zh-sg" {
            return .zhHans
        }
        if normalized == "zh-hant" || normalized.hasPrefix("zh-hant-") || normalized == "zh-tw" || normalized == "zh-hk" || normalized == "zh-mo" {
            return .zhHant
        }
        if normalized == "zh" { return .zhHans }
        if normalized == "ja" || normalized.hasPrefix("ja-") { return .ja }
        if normalized == "ko" || normalized.hasPrefix("ko-") { return .ko }
        if normalized == "de" || normalized.hasPrefix("de-") { return .de }
        if normalized == "fr" || normalized.hasPrefix("fr-") { return .fr }
        if normalized == "es" || normalized.hasPrefix("es-") { return .es }
        if normalized == "pt" || normalized.hasPrefix("pt-") { return .ptBR }
        if normalized == "it" || normalized.hasPrefix("it-") { return .it }
        if normalized == "ru" || normalized.hasPrefix("ru-") { return .ru }
        if normalized == "nl" || normalized.hasPrefix("nl-") { return .nl }
        if normalized == "pl" || normalized.hasPrefix("pl-") { return .pl }
        if normalized == "tr" || normalized.hasPrefix("tr-") { return .tr }
        if normalized == "uk" || normalized.hasPrefix("uk-") { return .uk }
        if normalized == "vi" || normalized.hasPrefix("vi-") { return .vi }
        if normalized == "id" || normalized.hasPrefix("id-") || normalized == "in" || normalized.hasPrefix("in-") { return .id }
        if normalized == "th" || normalized.hasPrefix("th-") { return .th }
        if normalized == "hi" || normalized.hasPrefix("hi-") { return .hi }
        if normalized == "sv" || normalized.hasPrefix("sv-") { return .sv }
        if normalized == "ar" || normalized.hasPrefix("ar-") { return .ar }
        if normalized == "he" || normalized.hasPrefix("he-") || normalized == "iw" || normalized.hasPrefix("iw-") { return .he }
        if normalized == "en" || normalized.hasPrefix("en-") { return .en }
        return nil
    }
}

private final class ClavigerL10nBundleToken {}

/// Thread-safe localization engine shared across macOS app, iOS app, and both AutoFill extensions.
public enum ClavigerL10n {
    public static let preferenceKey = "pref.languageOverride"

    private struct State: Sendable {
        var overrideLanguage: ClavigerLanguage?
        var testResourceRoot: URL?
    }

    private static let lock = OSAllocatedUnfairLock<State>(initialState: State())

    /// Shared App Group defaults when available (syncs host app language override into AutoFill extensions).
    public static func sharedDefaults() -> UserDefaults? {
        #if os(iOS)
        return UserDefaults(suiteName: ClavigerAppGroup.iosIdentifier)
        #elseif os(macOS)
        if let groupID = ClavigerAppGroup.macOSIdentifier() {
            return UserDefaults(suiteName: groupID)
        }
        return nil
        #else
        return nil
        #endif
    }

    /// Reads the persisted language preference (in-memory override -> launch arg -> App Group -> UserDefaults.standard).
    public static func persistedLanguage() -> ClavigerLanguage {
        if let stored = lock.withLock({ $0.overrideLanguage }) {
            return stored
        }
        if let argRaw = UserDefaults.standard.volatileDomain(forName: UserDefaults.argumentDomain)[preferenceKey] as? String,
           let lang = ClavigerLanguage(rawValue: argRaw) {
            return lang
        }
        if let envRaw = ProcessInfo.processInfo.environment["CLAVIGER_LANGUAGE"],
           let lang = ClavigerLanguage(rawValue: envRaw) {
            return lang
        }
        if let raw = sharedDefaults()?.string(forKey: preferenceKey),
           let lang = ClavigerLanguage(rawValue: raw) {
            return lang
        }
        if let raw = UserDefaults.standard.string(forKey: preferenceKey),
           let lang = ClavigerLanguage(rawValue: raw) {
            return lang
        }
        return .system
    }

    /// Persists the language preference to both App Group defaults and UserDefaults.standard.
    public static func setLanguage(_ language: ClavigerLanguage) {
        lock.withLock { $0.overrideLanguage = language }
        sharedDefaults()?.set(language.rawValue, forKey: preferenceKey)
        UserDefaults.standard.set(language.rawValue, forKey: preferenceKey)
    }

    /// Resets in-memory override cache (primarily for unit tests).
    public static func reloadFromDefaults() {
        lock.withLock { $0.overrideLanguage = nil }
    }

    /// Allows tests to point at an explicit Localization directory containing `<locale>.lproj`.
    public static func setTestResourceRoot(_ url: URL?) {
        lock.withLock { $0.testResourceRoot = url }
    }

    /// Resolves the active canonical locale among the 22 supported locales.
    public static func effectiveLanguage(preferredLanguages: [String] = Locale.preferredLanguages) -> ClavigerLanguage {
        let selected = persistedLanguage()
        if selected == .system {
            return ClavigerLanguage.resolve(fromPreferredLanguages: preferredLanguages)
        }
        return selected
    }

    public static var effectiveLocale: Locale {
        Locale(identifier: effectiveLanguage().rawValue)
    }

    public static var isRTL: Bool {
        effectiveLanguage().isRTL
    }

    /// Locates the `.lproj` bundle for a given canonical locale code.
    public static func bundle(for language: ClavigerLanguage) -> Bundle? {
        let code = language == .system ? effectiveLanguage().rawValue : language.rawValue
        return findLprojBundle(code: code) ?? findLprojBundle(code: "en")
    }

    private static func isClavigerLocalizationBundle(_ bundle: Bundle) -> Bool {
        let sentinel = "\u{0000}__CLAVIGER_BUNDLE_SENTINEL__"
        return bundle.localizedString(forKey: "qa.title", value: sentinel, table: "Localizable") != sentinel
    }

    private static func findLprojBundle(code: String) -> Bundle? {
        // 1. Explicit test override root
        if let root = lock.withLock({ $0.testResourceRoot }) {
            let candidate = root.appendingPathComponent("\(code).lproj", isDirectory: true)
            if let bundle = Bundle(url: candidate), isClavigerLocalizationBundle(bundle) {
                return bundle
            }
        }

        // 2. Bundle.main (standard .app / .appex bundle)
        if let path = Bundle.main.path(forResource: code, ofType: "lproj"),
           let bundle = Bundle(path: path),
           isClavigerLocalizationBundle(bundle) {
            return bundle
        }

        // 3. Bundle containing ClavigerL10n (framework / extension)
        let ownBundle = Bundle(for: ClavigerL10nBundleToken.self)
        if let path = ownBundle.path(forResource: code, ofType: "lproj"),
           let bundle = Bundle(path: path),
           isClavigerLocalizationBundle(bundle) {
            return bundle
        }

        // 4. App/test loaded bundles (excluding unrelated system frameworks)
        for candidateBundle in Bundle.allBundles {
            if let path = candidateBundle.path(forResource: code, ofType: "lproj"),
               let bundle = Bundle(path: path),
               isClavigerLocalizationBundle(bundle) {
                return bundle
            }
        }

        // 5. Source-tree fallback for SwiftPM `swift test` / `claviger-cli`
        let sourceLocalization = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // ClavigerCore
            .deletingLastPathComponent() // apps/apple
            .appendingPathComponent("Support/Localization/\(code).lproj", isDirectory: true)
        if FileManager.default.fileExists(atPath: sourceLocalization.path),
           let bundle = Bundle(url: sourceLocalization),
           isClavigerLocalizationBundle(bundle) {
            return bundle
        }

        return nil
    }

    public static func string(_ key: String, language: ClavigerLanguage? = nil) -> String {
        let resolved = language ?? effectiveLanguage()
        let fallbackMarker = "\u{0000}__CLAVIGER_MISSING__"
        if let targetBundle = bundle(for: resolved) {
            let value = targetBundle.localizedString(forKey: key, value: fallbackMarker, table: "Localizable")
            if value != fallbackMarker {
                return value
            }
        }
        if resolved != .en, let enBundle = bundle(for: .en) {
            let value = enBundle.localizedString(forKey: key, value: fallbackMarker, table: "Localizable")
            if value != fallbackMarker {
                return value
            }
        }
        return key
    }

    public static func format(_ key: String, language: ClavigerLanguage? = nil, arguments: [CVarArg]) -> String {
        let resolved = language ?? effectiveLanguage()
        let template = string(key, language: resolved)
        return String(format: template, locale: Locale(identifier: resolved.rawValue), arguments: arguments)
    }

    /// Plural-safe lookup backed by `Localizable.stringsdict` (using `NSStringPluralRuleType`).
    public static func plural(_ key: String, count: Int, language: ClavigerLanguage? = nil) -> String {
        let resolved = language ?? effectiveLanguage()
        let locale = Locale(identifier: resolved.rawValue)
        let fallbackMarker = "\u{0000}__CLAVIGER_MISSING__"
        if let targetBundle = bundle(for: resolved) {
            let template = targetBundle.localizedString(forKey: key, value: fallbackMarker, table: "Localizable")
            if template != fallbackMarker {
                return String(format: template, locale: locale, count)
            }
        }
        if resolved != .en, let enBundle = bundle(for: .en) {
            let template = enBundle.localizedString(forKey: key, value: fallbackMarker, table: "Localizable")
            if template != fallbackMarker {
                return String(format: template, locale: Locale(identifier: "en"), count)
            }
        }
        return String(format: key, locale: locale, count)
    }

    public static func formatDate(
        _ date: Date,
        dateStyle: DateFormatter.Style = .medium,
        timeStyle: DateFormatter.Style = .short,
        language: ClavigerLanguage? = nil
    ) -> String {
        let resolved = language ?? effectiveLanguage()
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: resolved.rawValue)
        formatter.dateStyle = dateStyle
        formatter.timeStyle = timeStyle
        return formatter.string(from: date)
    }

    public static func formatRelativeDate(
        _ date: Date,
        relativeTo now: Date = Date(),
        unitsStyle: RelativeDateTimeFormatter.UnitsStyle = .full,
        language: ClavigerLanguage? = nil
    ) -> String {
        let resolved = language ?? effectiveLanguage()
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: resolved.rawValue)
        formatter.unitsStyle = unitsStyle
        return formatter.localizedString(for: date, relativeTo: now)
    }

    public static func formatNumber(_ value: Int, language: ClavigerLanguage? = nil) -> String {
        let resolved = language ?? effectiveLanguage()
        let formatter = NumberFormatter()
        formatter.locale = Locale(identifier: resolved.rawValue)
        formatter.numberStyle = .decimal
        return formatter.string(from: NSNumber(value: value)) ?? String(value)
    }
}

/// Reactive `@Observable` bridge for SwiftUI views so switching languages in Settings updates UI immediately.
@Observable @MainActor
public final class ClavigerLocalizationStore {
    public static let shared = ClavigerLocalizationStore()

    public var language: ClavigerLanguage {
        didSet {
            ClavigerL10n.setLanguage(language)
            revision &+= 1
        }
    }

    public private(set) var revision: Int = 0

    private init() {
        language = ClavigerL10n.persistedLanguage()
    }

    public var effectiveLanguage: ClavigerLanguage {
        _ = revision
        return ClavigerL10n.effectiveLanguage()
    }

    public var effectiveLocale: Locale {
        _ = revision
        return ClavigerL10n.effectiveLocale
    }

    public var isRTL: Bool {
        _ = revision
        return ClavigerL10n.isRTL
    }

    #if canImport(SwiftUI)
    public var effectiveLayoutDirection: LayoutDirection {
        isRTL ? .rightToLeft : .leftToRight
    }
    #endif

    public func syncFromDefaults() {
        ClavigerL10n.reloadFromDefaults()
        let latest = ClavigerL10n.persistedLanguage()
        if latest != language {
            language = latest
        }
    }
}

#if canImport(SwiftUI)
public extension View {
    /// Pins sensitive/technical values (passwords, passphrases, TOTP codes, URLs, emails,
    /// usernames, SSH keys, recovery keys) to left-to-right even inside RTL Arabic/Hebrew layouts.
    func clavigerLTRData() -> some View {
        self.environment(\.layoutDirection, .leftToRight)
    }
}
#endif

// MARK: - Concise Top-Level Helpers

public func L10n(_ key: String) -> String {
    ClavigerL10n.string(key)
}

public func L10n(_ key: String, _ args: CVarArg...) -> String {
    ClavigerL10n.format(key, arguments: args)
}

public func L10nPlural(_ key: String, count: Int) -> String {
    ClavigerL10n.plural(key, count: count)
}
