import Foundation
#if os(macOS)
import AppKit
import ApplicationServices
#endif

public enum AutofillURLSource: String, Codable, Sendable, Equatable {
    case extensionIPC
    case accessibilityReader
    case none
}

public struct AutofillContext: Sendable, Equatable {
    public var appName: String?
    public var bundleID: String?
    public var activeTabURL: URL?
    public var activeTabTitle: String?
    public var urlSource: AutofillURLSource

    public init(
        appName: String? = nil,
        bundleID: String? = nil,
        activeTabURL: URL? = nil,
        activeTabTitle: String? = nil,
        urlSource: AutofillURLSource = .none
    ) {
        self.appName = appName
        self.bundleID = bundleID
        self.activeTabURL = activeTabURL
        self.activeTabTitle = activeTabTitle
        self.urlSource = urlSource
    }

    public var activeHost: String? {
        activeTabURL?.host?.lowercased()
    }

    public var displayLabel: String? {
        if let host = activeHost, !host.isEmpty {
            return host
        }
        if let appName = appName?.trimmingCharacters(in: .whitespacesAndNewlines), !appName.isEmpty {
            return appName
        }
        return nil
    }
}

public struct AXBrowserURLCandidate: Sendable, Equatable {
    public enum Source: Int, Sendable, Equatable {
        case webAreaURL = 3
        case windowDocument = 2
        case addressBar = 1
    }

    public let source: Source
    public let rawValue: String
    public let role: String?
    public let subrole: String?
    public let description: String?
    public let identifier: String?

    public init(
        source: Source,
        rawValue: String,
        role: String? = nil,
        subrole: String? = nil,
        description: String? = nil,
        identifier: String? = nil
    ) {
        self.source = source
        self.rawValue = rawValue
        self.role = role
        self.subrole = subrole
        self.description = description
        self.identifier = identifier
    }
}

public enum UniversalAutofillFallbackReason: String, Sendable, Equatable {
    case accessibilityPermissionDenied
    case noLoginFieldsFound
    case axWriteRejected
    case unsupportedPlatform
    case missingCredentials
}

public enum UniversalAutofillResult: Sendable, Equatable {
    case filledViaAccessibility(filledUsername: Bool, filledPassword: Bool)
    case fallbackToClipboard(reason: UniversalAutofillFallbackReason)
}

public struct QuickAccessRankingResult: Sendable, Equatable {
    public let items: [ItemSummary]
    public let pinnedCount: Int

    public init(items: [ItemSummary], pinnedCount: Int) {
        self.items = items
        self.pinnedCount = pinnedCount
    }
}

public enum UniversalAutofillEngine {
    public static let knownBrowserBundleIDs: Set<String> = [
        "com.apple.safari",
        "com.apple.safaritechnologypreview",
        "com.google.chrome",
        "com.google.chrome.beta",
        "com.google.chrome.canary",
        "com.google.chrome.dev",
        "company.thebrowser.browser",
        "com.brave.browser",
        "com.brave.browser.beta",
        "com.brave.browser.nightly",
        "com.microsoft.edgemac",
        "com.microsoft.edgemac.beta",
        "com.microsoft.edgemac.dev",
        "com.microsoft.edgemac.canary",
        "org.mozilla.firefox",
        "org.mozilla.firefoxdeveloperedition",
        "org.mozilla.nightly",
        "com.vivaldi.vivaldi",
        "com.operasoftware.opera",
        "com.kagi.kagimacos",
        "app.zen-browser.zen",
        "org.chromium.chromium",
    ]

    public static let knownDesktopAppDomains: [String: [String]] = [
        "com.tinyspeck.slackmacgap": ["slack.com"],
        "com.hnc.discord": ["discord.com", "discordapp.com"],
        "com.spotify.client": ["spotify.com"],
        "com.github.githubclient": ["github.com"],
        "com.figma.desktop": ["figma.com"],
        "us.zoom.xos": ["zoom.us", "zoom.com"],
        "com.microsoft.vscode": ["github.com", "visualstudio.com", "microsoft.com"],
        "com.linear": ["linear.app"],
        "notion.id": ["notion.so", "notion.site"],
        "md.obsidian": ["obsidian.md"],
        "com.apple.dt.xcode": ["apple.com", "icloud.com"],
        "com.dropbox.client": ["dropbox.com"],
        "com.docker.docker": ["docker.com"],
        "com.postmanlabs.mac": ["postman.com"],
        "com.openai.chat": ["openai.com", "chatgpt.com"],
        "com.anthropic.claudefordesktop": ["claude.ai", "anthropic.com"],
        "com.1password.1password": ["1password.com"],
        "com.telegram.desktop": ["telegram.org"],
        "ru.keepcoder.telegram": ["telegram.org"],
        "com.valvesoftware.steam": ["steampowered.com", "steamcommunity.com"],
        "net.whatsapp.whatsapp": ["whatsapp.com"],
        "org.whispersystems.signal-desktop": ["signal.org"],
        "com.microsoft.teams2": ["microsoft.com", "teams.microsoft.com"],
        "com.microsoft.teams": ["microsoft.com", "teams.microsoft.com"],
        "com.atlassian.trello": ["trello.com", "atlassian.com"],
        "com.raycast.macos": ["raycast.com"],
        "com.sublimetext.4": ["sublimetext.com"],
        "com.jetbrains.intellij": ["jetbrains.com"],
    ]

    private static let multiPartPublicSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.hk", "org.hk", "gov.hk", "edu.hk",
        "com.tw", "org.tw", "gov.tw", "edu.tw",
        "com.sg", "org.sg", "gov.sg", "edu.sg",
        "com.br", "org.br", "net.br", "gov.br", "edu.br",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
        "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz",
        "co.in", "org.in", "net.in", "gov.in", "ac.in",
        "co.za", "org.za", "net.za", "gov.za", "ac.za",
        "com.mx", "org.mx", "com.ar", "com.tr", "co.il", "co.id", "co.th",
        "com.my", "com.ph", "com.vn", "com.ua", "com.pl", "com.sa", "com.eg",
        "com.ng", "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "sc.ke", "me.ke", "mobi.ke", "info.ke",
        "com.co", "com.pe", "com.cl", "com.ve", "com.pk", "com.bd",
        "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app",
        "herokuapp.com", "appspot.com", "web.app", "firebaseapp.com",
        "cloudfront.net", "amazonaws.com", "azurewebsites.net",
        "workers.dev", "fly.dev", "onrender.com", "railway.app", "supabase.co",
        "blogspot.com", "eu.org", "glitch.me", "replit.dev", "replit.app",
        "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    ]

    private static let threePartPublicSuffixes: Set<String> = [
        "s3.amazonaws.com",
    ]

    private static let genericCCSlds: Set<String> = [
        "co", "com", "org", "net", "gov", "govt", "edu", "ac", "mil",
        "go", "or", "ne", "ed", "gr", "lg", "sch", "nhs", "police", "mod",
        "int", "info", "biz", "nom", "pro", "ltd", "plc",
    ]

    private static let usState3LabelPrefixes: Set<String> = [
        "k12", "lib", "cc", "tec", "state", "gen", "dst", "cog", "mus",
    ]

    private static let ignoredBundleTokens: Set<String> = [
        "com", "org", "net", "app", "mac", "macos", "apple",
        "desktop", "client", "helper", "browser", "thebrowser", "company",
    ]

    public static func isKnownBrowser(bundleID: String?) -> Bool {
        guard let bundleID else { return false }
        return knownBrowserBundleIDs.contains(bundleID.lowercased())
    }

    public static func registrableDomain(for host: String) -> String {
        let normalized = host
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
        guard !normalized.isEmpty else { return "" }

        // Do not collapse IPv4/IPv6 addresses or localhost.
        if normalized == "localhost" || normalized.contains(":") ||
            normalized.allSatisfy({ $0.isNumber || $0 == "." }) {
            return normalized
        }

        let labels = normalized.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return normalized }

        let tld = labels[labels.count - 1]
        let sld = labels[labels.count - 2]
        let lastTwo = "\(sld).\(tld)"

        // AWS endpoints: require exact host match for any *.amazonaws.com host
        // (including s3.dualstack.<region>.amazonaws.com, execute-api.<region>.amazonaws.com, etc.)
        // so distinct buckets, tenants, or APIs never share a registrable domain.
        if lastTwo == "amazonaws.com" {
            return ""
        }

        // 3-label public suffixes such as s3.amazonaws.com, k12.ca.us, lib.ca.us
        if labels.count >= 3 {
            let lastThree = labels.suffix(3).joined(separator: ".")
            let isUSState3Label = tld == "us" && sld.count == 2 && usState3LabelPrefixes.contains(labels[labels.count - 3])
            if threePartPublicSuffixes.contains(lastThree) || isUSState3Label {
                return labels.count >= 4 ? labels.suffix(4).joined(separator: ".") : ""
            }
        }

        let isMultiPartPublicSuffix =
            multiPartPublicSuffixes.contains(lastTwo) ||
            (tld.count == 2 && genericCCSlds.contains(sld))
        if isMultiPartPublicSuffix {
            return labels.count >= 3 ? labels.suffix(3).joined(separator: ".") : ""
        }
        return lastTwo
    }

    public static func normalizeBrowserURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 2048 else { return nil }
        guard !trimmed.contains(where: { $0.isWhitespace || $0.isNewline }) else { return nil }

        let lowered = trimmed.lowercased()
        let blockedPrefixes = [
            "about:", "chrome:", "chrome-extension:", "edge:", "brave:",
            "arc:", "safari-web-extension:", "moz-extension:", "file:",
            "javascript:", "data:", "blob:", "view-source:",
        ]
        if blockedPrefixes.contains(where: { lowered.hasPrefix($0) }) {
            return nil
        }

        if lowered.hasPrefix("https://") || lowered.hasPrefix("http://") {
            guard let components = URLComponents(string: trimmed),
                  let host = components.host?.lowercased(),
                  isValidWebHost(host) else {
                return nil
            }
            return components.url
        }

        // Browsers (Safari/Chrome/Arc) often omit "https://" in the address bar AXValue.
        guard !trimmed.contains("://") else { return nil }
        let candidate = "https://\(trimmed)"
        guard let components = URLComponents(string: candidate),
              let host = components.host?.lowercased(),
              isValidWebHost(host),
              host.contains(".") || host == "localhost" else {
            return nil
        }
        return components.url
    }

    private static func isValidWebHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= 253 else { return false }
        if host == "localhost" { return true }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        return labels.allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                label.utf8.allSatisfy { byte in
                    (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) || byte == 45
                }
        }
    }

    public static func isAddressBarElement(
        role: String?,
        subrole: String?,
        description: String?,
        identifier: String?
    ) -> Bool {
        let normalizedRole = role?.lowercased() ?? ""
        guard normalizedRole == "axtextfield" || normalizedRole == "axcombobox" || normalizedRole.isEmpty else {
            return false
        }
        if subrole?.lowercased() == "axsecuretextfield" {
            return false
        }
        let desc = description?.lowercased() ?? ""
        let ident = identifier?.lowercased() ?? ""
        let hints = [
            "address and search",
            "address bar",
            "smart search field",
            "web_browser_address",
            "urlbar",
            "location",
            "omnibox",
            "address",
            "url",
        ]
        return hints.contains { desc.contains($0) || ident.contains($0) }
    }

    public static func extractBrowserURL(from candidates: [AXBrowserURLCandidate]) -> URL? {
        let ordered = candidates.sorted { $0.source.rawValue > $1.source.rawValue }
        for candidate in ordered {
            if candidate.source == .addressBar {
                let hasMetadata = candidate.role != nil || candidate.description != nil || candidate.identifier != nil
                if hasMetadata && !isAddressBarElement(
                    role: candidate.role,
                    subrole: candidate.subrole,
                    description: candidate.description,
                    identifier: candidate.identifier
                ) {
                    continue
                }
            }
            if let url = normalizeBrowserURL(candidate.rawValue) {
                return url
            }
        }
        return nil
    }

    public static func matchScore(for item: ItemSummary, originURL: URL) -> Int {
        let context = AutofillContext(activeTabURL: originURL, urlSource: .extensionIPC)
        return matchScore(for: item, context: context)
    }

    /// Strict stored-URI/host authorization for IPC fill, TOTP, and password update.
    /// Never authorizes based on `item.name` substring heuristics.
    public static func strictOriginMatchScore(for item: ItemSummary, originURL: URL) -> Int {
        guard let activeHost = originURL.host?.lowercased(), !activeHost.isEmpty,
              let itemHostLower = normalizedItemHost(item.host) else {
            return 0
        }
        if itemHostLower == activeHost {
            return 300
        }
        let activeDomain = registrableDomain(for: activeHost)
        if !activeDomain.isEmpty, registrableDomain(for: itemHostLower) == activeDomain {
            return 220
        }
        return 0
    }

    public static func matchScore(for item: ItemSummary, context: AutofillContext) -> Int {
        var bestScore = 0
        let itemNameLower = item.name.lowercased()
        let itemHostLower = normalizedItemHost(item.host)

        // 1. Active browser tab URL matching (from Chrome extension IPC OR zero-extension AX reader).
        if let activeHost = context.activeHost, !activeHost.isEmpty {
            let activeDomain = registrableDomain(for: activeHost)
            if let itemHostLower {
                if itemHostLower == activeHost {
                    bestScore = max(bestScore, 300)
                } else if !activeDomain.isEmpty, registrableDomain(for: itemHostLower) == activeDomain {
                    bestScore = max(bestScore, 220)
                }
            }
            let domainRoot = activeDomain.split(separator: ".").first.map(String.init) ?? ""
            if domainRoot.count >= 3, itemNameLower.contains(domainRoot) {
                bestScore = max(bestScore, 180)
            }
        }

        // 2. macOS app bundle ID & app:// URI matching.
        if let bundleID = context.bundleID?.lowercased(), !bundleID.isEmpty {
            let appURI = "app://\(bundleID)"
            if let rawHost = item.host?.lowercased(), rawHost == appURI || rawHost == bundleID {
                bestScore = max(bestScore, 280)
            } else if itemNameLower.contains(appURI) || itemNameLower.contains(bundleID) {
                bestScore = max(bestScore, 280)
            }

            if let mappedDomains = knownDesktopAppDomains[bundleID] {
                for domain in mappedDomains {
                    let mappedBase = registrableDomain(for: domain)
                    if let itemHostLower,
                       itemHostLower == domain || registrableDomain(for: itemHostLower) == mappedBase {
                        bestScore = max(bestScore, 240)
                    }
                    let root = mappedBase.split(separator: ".").first.map(String.init) ?? ""
                    if root.count >= 3, itemNameLower.contains(root) {
                        bestScore = max(bestScore, 190)
                    }
                }
            }
        }

        // 3. Fallback token matching on app name & bundle ID (skip browser brand tokens when a site URL is known).
        let suppressBrowserTokens = isKnownBrowser(bundleID: context.bundleID) && context.activeHost != nil
        if !suppressBrowserTokens {
            let tokens = contextTokens(appName: context.appName, bundleID: context.bundleID)
            if !tokens.isEmpty {
                let rawHost = item.host?.lowercased() ?? ""
                if tokens.contains(where: { itemNameLower.contains($0) || rawHost.contains($0) }) {
                    bestScore = max(bestScore, 100)
                }
            }
        }

        return bestScore
    }

    public static func rankForQuickAccess(
        items: [ItemSummary],
        query: String,
        context: AutofillContext
    ) -> QuickAccessRankingResult {
        let base = ItemSummary.matching(query, in: items)
        let scored = base.enumerated().map { index, item in
            (index: index, item: item, score: matchScore(for: item, context: context))
        }
        let pinned = scored
            .filter { $0.score > 0 }
            .sorted { lhs, rhs in
                if lhs.score != rhs.score { return lhs.score > rhs.score }
                return lhs.index < rhs.index
            }
        guard !pinned.isEmpty else {
            return QuickAccessRankingResult(items: base, pinnedCount: 0)
        }
        let rest = scored.filter { $0.score == 0 }.map(\.item)
        return QuickAccessRankingResult(
            items: pinned.map(\.item) + rest,
            pinnedCount: pinned.count
        )
    }

    private static func normalizedItemHost(_ rawHost: String?) -> String? {
        guard let rawHost = rawHost?.trimmingCharacters(in: .whitespacesAndNewlines), !rawHost.isEmpty else {
            return nil
        }
        let lowered = rawHost.lowercased()
        if lowered.hasPrefix("app://") {
            return nil
        }
        if lowered.contains("://"), let url = URL(string: lowered), let host = url.host?.lowercased() {
            return host
        }
        if let slash = lowered.firstIndex(of: "/") {
            return String(lowered[..<slash])
        }
        return lowered
    }

    private static func contextTokens(appName: String?, bundleID: String?) -> [String] {
        var tokens = [String]()
        if let name = appName?.lowercased().trimmingCharacters(in: .whitespacesAndNewlines), name.count >= 3 {
            tokens.append(name)
            for part in name.split(separator: " ") where part.count >= 3 {
                tokens.append(String(part))
            }
        }
        if let bundle = bundleID?.lowercased() {
            for part in bundle.split(separator: ".") where part.count >= 3 && !ignoredBundleTokens.contains(String(part)) {
                tokens.append(String(part))
            }
        }
        return Array(Set(tokens))
    }

    // MARK: - macOS AXUIElement Universal Autofill & Zero-Extension Browser URL Reader

    #if os(macOS)
    public static func isAccessibilityTrusted() -> Bool {
        AXIsProcessTrusted()
    }

    public static func resolveContext(
        appName: String?,
        bundleID: String?,
        pid: pid_t?,
        extensionTabURL: URL?,
        extensionTabTitle: String?
    ) -> AutofillContext {
        if isKnownBrowser(bundleID: bundleID) {
            if let extensionTabURL {
                return AutofillContext(
                    appName: appName,
                    bundleID: bundleID,
                    activeTabURL: extensionTabURL,
                    activeTabTitle: extensionTabTitle,
                    urlSource: .extensionIPC
                )
            }
            if let pid, let bundleID, let axURL = readActiveBrowserURL(for: pid, bundleID: bundleID) {
                return AutofillContext(
                    appName: appName,
                    bundleID: bundleID,
                    activeTabURL: axURL,
                    activeTabTitle: nil,
                    urlSource: .accessibilityReader
                )
            }
        }
        return AutofillContext(
            appName: appName,
            bundleID: bundleID,
            activeTabURL: nil,
            activeTabTitle: nil,
            urlSource: .none
        )
    }

    public static func readActiveBrowserURL(for pid: pid_t, bundleID: String) -> URL? {
        guard AXIsProcessTrusted(), isKnownBrowser(bundleID: bundleID) else { return nil }
        let appElement = AXUIElementCreateApplication(pid)
        guard let window = focusedOrFirstWindow(of: appElement) else { return nil }

        var candidates = [AXBrowserURLCandidate]()

        if let docURL = stringOrURLAttribute(window, attribute: kAXDocumentAttribute as CFString) {
            candidates.append(AXBrowserURLCandidate(source: .windowDocument, rawValue: docURL))
        }

        // Bounded BFS over the frontmost browser window to find AXWebArea (AXURL) or address bar AXTextField.
        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var index = 0
        let maxDepth = 12
        let maxNodes = 350

        while index < queue.count && index < maxNodes {
            let (element, depth) = queue[index]
            index += 1

            let role = stringAttribute(element, attribute: kAXRoleAttribute as CFString)
            let subrole = stringAttribute(element, attribute: kAXSubroleAttribute as CFString)

            if role == "AXWebArea" {
                if let urlStr = stringOrURLAttribute(element, attribute: "AXURL" as CFString) {
                    candidates.append(AXBrowserURLCandidate(source: .webAreaURL, rawValue: urlStr, role: role))
                    if let resolved = extractBrowserURL(from: candidates) {
                        return resolved
                    }
                }
            } else if role == (kAXTextFieldRole as String) || role == (kAXComboBoxRole as String) {
                let desc = stringAttribute(element, attribute: kAXDescriptionAttribute as CFString)
                let ident = stringAttribute(element, attribute: kAXIdentifierAttribute as CFString)
                if isAddressBarElement(role: role, subrole: subrole, description: desc, identifier: ident) {
                    if let urlStr = stringOrURLAttribute(element, attribute: "AXURL" as CFString) {
                        candidates.append(AXBrowserURLCandidate(
                            source: .addressBar,
                            rawValue: urlStr,
                            role: role,
                            subrole: subrole,
                            description: desc,
                            identifier: ident
                        ))
                    } else if let valStr = stringOrURLAttribute(element, attribute: kAXValueAttribute as CFString) {
                        candidates.append(AXBrowserURLCandidate(
                            source: .addressBar,
                            rawValue: valStr,
                            role: role,
                            subrole: subrole,
                            description: desc,
                            identifier: ident
                        ))
                    }
                }
            }

            guard depth < maxDepth else { continue }
            for child in childElements(of: element) {
                if queue.count >= maxNodes { break }
                queue.append((child, depth + 1))
            }
        }

        return extractBrowserURL(from: candidates)
    }

    public static func fillCredentials(
        pid: pid_t,
        username: String?,
        password: String?
    ) -> UniversalAutofillResult {
        guard AXIsProcessTrusted() else {
            return .fallbackToClipboard(reason: .accessibilityPermissionDenied)
        }
        let cleanUser = username?.isEmpty == false ? username : nil
        let cleanPass = password?.isEmpty == false ? password : nil
        guard cleanUser != nil || cleanPass != nil else {
            return .fallbackToClipboard(reason: .missingCredentials)
        }

        let appElement = AXUIElementCreateApplication(pid)
        guard let window = focusedOrFirstWindow(of: appElement) else {
            return .fallbackToClipboard(reason: .noLoginFieldsFound)
        }

        let fields = collectEditableFields(in: window)
        guard !fields.isEmpty else {
            return .fallbackToClipboard(reason: .noLoginFieldsFound)
        }

        let passwordIndex = fields.firstIndex(where: \.isSecure)
        let passwordField = passwordIndex.map { fields[$0] }
        let usernameField: CollectedAXField? = {
            if let pwIdx = passwordIndex {
                return fields[..<pwIdx].last(where: { !$0.isSecure })
            }
            return fields.first(where: { !$0.isSecure && $0.isFocused }) ?? fields.first(where: { !$0.isSecure })
        }()

        guard passwordField != nil || usernameField != nil else {
            return .fallbackToClipboard(reason: .noLoginFieldsFound)
        }

        var filledUsername = false
        var filledPassword = false

        if let usernameField, let cleanUser {
            if writeAXValue(cleanUser, to: usernameField.element, verifyReadback: true) {
                filledUsername = true
            }
        }
        if let passwordField, let cleanPass {
            if writeAXValue(cleanPass, to: passwordField.element, verifyReadback: false) {
                filledPassword = true
            }
        }

        if filledUsername || filledPassword {
            return .filledViaAccessibility(filledUsername: filledUsername, filledPassword: filledPassword)
        }
        return .fallbackToClipboard(reason: .axWriteRejected)
    }

    private struct CollectedAXField {
        let element: AXUIElement
        let isSecure: Bool
        let isFocused: Bool
    }

    private static func collectEditableFields(in window: AXUIElement) -> [CollectedAXField] {
        var result = [CollectedAXField]()
        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var index = 0
        let maxDepth = 12
        let maxNodes = 400

        while index < queue.count && index < maxNodes {
            let (element, depth) = queue[index]
            index += 1

            let role = stringAttribute(element, attribute: kAXRoleAttribute as CFString)
            let subrole = stringAttribute(element, attribute: kAXSubroleAttribute as CFString)

            if role == (kAXTextFieldRole as String) || role == "AXSecureTextField" || role == (kAXComboBoxRole as String) {
                let desc = stringAttribute(element, attribute: kAXDescriptionAttribute as CFString)
                let ident = stringAttribute(element, attribute: kAXIdentifierAttribute as CFString)
                let isSearch = subrole == (kAXSearchFieldSubrole as String)
                let isAddressBar = isAddressBarElement(role: role, subrole: subrole, description: desc, identifier: ident)
                let enabled = boolAttribute(element, attribute: kAXEnabledAttribute as CFString) ?? true
                if !isSearch && !isAddressBar && enabled && isValueSettable(element) {
                    let isSecure = role == "AXSecureTextField" || subrole == (kAXSecureTextFieldSubrole as String)
                    let isFocused = boolAttribute(element, attribute: kAXFocusedAttribute as CFString) ?? false
                    result.append(CollectedAXField(element: element, isSecure: isSecure, isFocused: isFocused))
                }
            }

            guard depth < maxDepth else { continue }
            for child in childElements(of: element) {
                if queue.count >= maxNodes { break }
                queue.append((child, depth + 1))
            }
        }
        return result
    }

    private static func writeAXValue(_ value: String, to element: AXUIElement, verifyReadback: Bool) -> Bool {
        _ = AXUIElementSetAttributeValue(element, kAXFocusedAttribute as CFString, kCFBooleanTrue)
        let status = AXUIElementSetAttributeValue(element, kAXValueAttribute as CFString, value as CFTypeRef)
        guard status == .success else { return false }
        if verifyReadback, let readback = stringAttribute(element, attribute: kAXValueAttribute as CFString) {
            return readback == value
        }
        return true
    }

    private static func focusedOrFirstWindow(of app: AXUIElement) -> AXUIElement? {
        var value: CFTypeRef?
        if AXUIElementCopyAttributeValue(app, kAXFocusedWindowAttribute as CFString, &value) == .success,
           let value, CFGetTypeID(value) == AXUIElementGetTypeID() {
            return (value as! AXUIElement)
        }
        if AXUIElementCopyAttributeValue(app, kAXWindowsAttribute as CFString, &value) == .success,
           let windows = value as? [AXUIElement], let first = windows.first {
            return first
        }
        return nil
    }

    private static func childElements(of element: AXUIElement) -> [AXUIElement] {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &value) == .success,
              let children = value as? [AXUIElement] else {
            return []
        }
        return children
    }

    private static func stringAttribute(_ element: AXUIElement, attribute: CFString) -> String? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute, &value) == .success, let value else {
            return nil
        }
        return value as? String
    }

    private static func stringOrURLAttribute(_ element: AXUIElement, attribute: CFString) -> String? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute, &value) == .success, let value else {
            return nil
        }
        if let str = value as? String { return str }
        if let url = value as? URL { return url.absoluteString }
        return nil
    }

    private static func boolAttribute(_ element: AXUIElement, attribute: CFString) -> Bool? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attribute, &value) == .success, let value else {
            return nil
        }
        if let num = value as? NSNumber { return num.boolValue }
        return nil
    }

    private static func isValueSettable(_ element: AXUIElement) -> Bool {
        var settable: DarwinBoolean = false
        let err = AXUIElementIsAttributeSettable(element, kAXValueAttribute as CFString, &settable)
        return err == .success && settable.boolValue
    }
    #endif
}
