import Foundation
#if os(macOS)
import AppKit
#if !CLAVIGER_APP_STORE
import ApplicationServices
#endif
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
    case crossOriginFrameBlocked
    case unsupportedPlatform
    case missingCredentials
}

public enum UniversalAutofillResult: Sendable, Equatable {
    case filledViaAccessibility(filledUsername: Bool, filledPassword: Bool)
    case fallbackToClipboard(reason: UniversalAutofillFallbackReason)
}

public enum DirectFillStrategy: Sendable, Equatable {
    case accessibilityDirect(filledUsername: Bool, filledPassword: Bool)
    case pasteWithClipboardRestore(text: String)
    case clipboardFallbackAutoPasteDisabled(text: String)
    case clipboardFallbackNeedsAccessibility(text: String)
    case clipboardFallbackNoTargetApp(text: String)
    case noCredentials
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
        "com.duckduckgo.macos.browser",
        "com.duckduckgo.macos.browser.app-store",
        "company.thebrowser.dia",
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
        "cloudfront.net", "amazonaws.com", "azurewebsites.net", "azurestaticapps.net",
        "azureedge.net",
        "workers.dev", "fly.dev", "onrender.com", "railway.app", "supabase.co",
        "blogspot.com", "eu.org", "glitch.me", "replit.dev", "replit.app",
        "ngrok.io", "ngrok-free.app", "trycloudflare.com",
        "duckdns.org", "wixsite.com", "notion.site", "webflow.io",
        "ddns.net", "no-ip.org", "hopto.org", "zapto.org", "sytes.net",
        "bounceme.net", "myftp.org", "servehttp.com", "dynu.net", "000webhostapp.com",
        "surge.sh", "now.sh", "deno.dev", "val.run", "koyeb.app", "pythonanywhere.com",
        "bitbucket.io", "sourceforge.io", "readthedocs.io", "gitbook.io",
    ]

    private static let threePartPublicSuffixes: Set<String> = [
        "s3.amazonaws.com",
        "cloudapp.azure.com",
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

        // Cloud multi-tenant hosting suffixes: require exact host match (return "") so distinct
        // regional or numbered-tier tenants never share a registrable domain.
        // For dual-use apex+tenant services (e.g. wordpress.com, sharepoint.com, auth0.com),
        // require exact host match on any subdomain (labels.count >= 3) while keeping bare 2-label apex usable.
        let dualUseTenantDomains: Set<String> = [
            "auth0.com", "wordpress.com", "sharepoint.com", "tumblr.com",
            "substack.com", "medium.com", "squarespace.com", "zendesk.com",
            "force.com", "okta.com", "onelogin.com",
        ]
        if lastTwo == "amazonaws.com" ||
            lastTwo == "azurestaticapps.net" ||
            lastTwo == "azurewebsites.net" ||
            lastTwo == "azureedge.net" ||
            lastTwo == "azurecontainerapps.io" ||
            lastTwo == "azurefd.net" ||
            lastTwo == "trafficmanager.net" ||
            lastTwo == "windows.net" ||
            lastTwo == "run.app" ||
            lastTwo == "googleapis.com" ||
            lastTwo == "googleusercontent.com" ||
            lastTwo == "cloudflarestorage.com" ||
            lastTwo == "myshopify.com" ||
            (dualUseTenantDomains.contains(lastTwo) && labels.count >= 3) ||
            (labels.count >= 3 && labels.suffix(3).joined(separator: ".") == "cloudapp.azure.com") {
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

    public static func originsMatch(_ lhs: URL, _ rhs: URL) -> Bool {
        guard let lhsScheme = lhs.scheme?.lowercased(),
              let rhsScheme = rhs.scheme?.lowercased(),
              lhsScheme == rhsScheme,
              let lhsHost = lhs.host?.lowercased(),
              let rhsHost = rhs.host?.lowercased(),
              lhsHost == rhsHost else {
            return false
        }
        let defaultPort = lhsScheme == "https" ? 443 : (lhsScheme == "http" ? 80 : nil)
        return (lhs.port ?? defaultPort) == (rhs.port ?? defaultPort)
    }

    /// Strict Bitwarden URI rule authorization against a full page URL.
    public static func strictOriginMatchScore(for uriRules: [SavedURIRule], originURL: URL) -> Int {
        guard let activeScheme = originURL.scheme?.lowercased(),
              activeScheme == "https" || activeScheme == "http",
              let activeHost = originURL.host?.lowercased(), !activeHost.isEmpty else {
            return 0
        }
        let activeDefaultPort = activeScheme == "https" ? 443 : 80
        let activePort = originURL.port ?? activeDefaultPort
        var best = 0
        let activeDomain = registrableDomain(for: activeHost)
        for rule in uriRules {
            let matchType = rule.match ?? 0
            // 5=Never, 2=StartsWith, 4=Regex fail closed for strict origin authorization.
            if matchType == 5 || (matchType != 0 && matchType != 1 && matchType != 3) {
                continue
            }
            guard let savedURL = normalizeBrowserURL(rule.uri),
                  let savedScheme = savedURL.scheme?.lowercased(),
                  let savedHost = savedURL.host?.lowercased(), !savedHost.isEmpty else {
                continue
            }
            let savedDefaultPort = savedScheme == "https" ? 443 : (savedScheme == "http" ? 80 : nil)
            let savedPort = savedURL.port ?? savedDefaultPort
            switch matchType {
            case 3: // Exact
                guard let savedComps = URLComponents(url: savedURL, resolvingAgainstBaseURL: false),
                      let activeComps = URLComponents(url: originURL, resolvingAgainstBaseURL: false) else {
                    continue
                }
                let normSavedPath = savedComps.percentEncodedPath.isEmpty ? "/" : savedComps.percentEncodedPath
                let normActivePath = activeComps.percentEncodedPath.isEmpty ? "/" : activeComps.percentEncodedPath
                if savedScheme == activeScheme && savedHost == activeHost && savedPort == activePort &&
                    normSavedPath == normActivePath &&
                    savedComps.percentEncodedQuery == activeComps.percentEncodedQuery &&
                    savedComps.percentEncodedFragment == activeComps.percentEncodedFragment {
                    best = max(best, 300)
                }
            case 1: // Host
                if savedScheme == activeScheme && savedHost == activeHost && savedPort == activePort {
                    best = max(best, 300)
                }
            case 0: // Base Domain
                if savedScheme != activeScheme { continue }
                if let explicitSavedPort = savedURL.port, explicitSavedPort != activePort { continue }
                if savedHost == activeHost {
                    best = max(best, 300)
                } else if !activeDomain.isEmpty, registrableDomain(for: savedHost) == activeDomain {
                    best = max(best, 220)
                }
            default:
                break
            }
        }
        return best
    }

    /// Strict stored-URI/host authorization for IPC fill, TOTP, and password update.
    /// Never authorizes based on `item.name` substring heuristics and respects saved Bitwarden URI match rules.
    public static func strictOriginMatchScore(for item: ItemSummary, originURL: URL) -> Int {
        guard let activeScheme = originURL.scheme?.lowercased(),
              activeScheme == "https" || activeScheme == "http",
              let activeHost = originURL.host?.lowercased(), !activeHost.isEmpty else {
            return 0
        }
        if !item.uriRules.isEmpty {
            return strictOriginMatchScore(for: item.uriRules, originURL: originURL)
        }
        guard let itemHostLower = normalizedItemHost(item.host) else {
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
        let allItemHosts: [String] = item.reprompt ? [] : {
            var hosts = item.searchHosts.compactMap { normalizedItemHost($0) }
            if let itemHostLower, !hosts.contains(itemHostLower) {
                hosts.insert(itemHostLower, at: 0)
            }
            return hosts
        }()

        // 1. Active browser tab URL matching (from Chrome extension IPC OR zero-extension AX reader).
        if let activeTabURL = context.activeTabURL,
           let activeHost = context.activeHost, !activeHost.isEmpty {
            if !item.uriRules.isEmpty {
                let strictScore = strictOriginMatchScore(for: item, originURL: activeTabURL)
                bestScore = max(bestScore, strictScore)
            } else {
                let activeDomain = registrableDomain(for: activeHost)
                for candidateHost in allItemHosts {
                    if candidateHost == activeHost {
                        bestScore = max(bestScore, 300)
                    } else if !activeDomain.isEmpty, registrableDomain(for: candidateHost) == activeDomain {
                        bestScore = max(bestScore, 220)
                    }
                }
                let domainRoot = activeDomain.split(separator: ".").first.map(String.init) ?? ""
                if domainRoot.count >= 3, itemNameLower.contains(domainRoot) {
                    bestScore = max(bestScore, 180)
                }
            }
        }

        // 2. macOS app bundle ID & app:// URI matching.
        if let bundleID = context.bundleID?.lowercased(), !bundleID.isEmpty {
            let appURI = "app://\(bundleID)"
            let rawHosts = item.reprompt ? [] : ([item.host].compactMap { $0?.lowercased() } + item.searchHosts.map { $0.lowercased() })
            if rawHosts.contains(where: { $0 == appURI || $0 == bundleID }) {
                bestScore = max(bestScore, 280)
            } else if itemNameLower.contains(appURI) || itemNameLower.contains(bundleID) {
                bestScore = max(bestScore, 280)
            }

            if let mappedDomains = knownDesktopAppDomains[bundleID] {
                for domain in mappedDomains {
                    let mappedBase = registrableDomain(for: domain)
                    for candidateHost in allItemHosts {
                        if candidateHost == domain || registrableDomain(for: candidateHost) == mappedBase {
                            bestScore = max(bestScore, 240)
                        }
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
                let rawHosts = item.reprompt ? [] : ([item.host].compactMap { $0?.lowercased() } + item.searchHosts.map { $0.lowercased() })
                if tokens.contains(where: { token in itemNameLower.contains(token) || rawHosts.contains(where: { $0.contains(token) }) }) {
                    bestScore = max(bestScore, 100)
                }
            }
        }

        return bestScore
    }

    public static func rankForQuickAccess(
        items: [ItemSummary],
        query: String,
        context: AutofillContext,
        omniSearch: ((OmniSearchRequest) -> OmniSearchResponse)? = nil
    ) -> QuickAccessRankingResult {
        if let omniSearch {
            let itemsByID = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let req = OmniSearchRequest(
                query: query,
                context: OmniSearchContext(
                    origin: context.activeTabURL?.absoluteString,
                    bundleId: context.bundleID,
                    activeTabTitle: context.activeTabTitle
                ),
                scope: OmniSearchScope(),
                limit: max(items.count, 100)
            )
            let response = omniSearch(req)
            var rankedItems = [ItemSummary]()
            var pinnedCount = 0
            rankedItems.reserveCapacity(response.hits.count)
            for hit in response.hits {
                guard let uuid = hit.uuid, let item = itemsByID[uuid] else { continue }
                rankedItems.append(item)
                let ctxScore = matchScore(for: item, context: context)
                if ctxScore > 0 || (query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && hit.score >= 1200) {
                    pinnedCount += 1
                }
            }
            return QuickAccessRankingResult(items: rankedItems, pinnedCount: pinnedCount)
        }
        let base = ItemSummary.matching(query, in: items)
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let tokens = ItemSummary.searchTokens(from: trimmedQuery)
        let scored = base.enumerated().map { index, item in
            let contextScore = matchScore(for: item, context: context)
            let queryScore = tokens.isEmpty ? 0 : ItemSummary.searchScore(for: item, tokens: tokens, fullQuery: trimmedQuery)
            return (index: index, item: item, contextScore: contextScore, queryScore: queryScore)
        }
        let pinned = scored
            .filter { $0.contextScore > 0 }
            .sorted { lhs, rhs in
                if lhs.contextScore != rhs.contextScore { return lhs.contextScore > rhs.contextScore }
                if lhs.queryScore != rhs.queryScore { return lhs.queryScore > rhs.queryScore }
                return lhs.index < rhs.index
            }
        guard !pinned.isEmpty else {
            return QuickAccessRankingResult(items: base, pinnedCount: 0)
        }
        // `base` is already relevance-sorted by `ItemSummary.matching` when `query` is non-empty.
        let rest = scored.filter { $0.contextScore == 0 }.map(\.item)
        return QuickAccessRankingResult(
            items: pinned.map(\.item) + rest,
            pinnedCount: pinned.count
        )
    }

    /// Secret-free vault search for Chrome / MV3 Native Messaging (`vault.search`).
    /// Strictly respects `reprompt` redaction and never includes passwords, TOTP seeds, notes, or hidden values.
    public static func searchNativeMessagingMatches(
        in items: [ItemSummary],
        query: String,
        origin: URL?,
        tabTitle: String?,
        limit: Int = 50,
        omniSearch: ((OmniSearchRequest) -> OmniSearchResponse)? = nil
    ) -> [NativeMessagingMatch] {
        let clampedLimit = min(max(limit, 1), 200)
        if let omniSearch {
            let itemsByID = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let req = OmniSearchRequest(
                query: query,
                context: OmniSearchContext(
                    origin: origin?.absoluteString,
                    bundleId: nil,
                    activeTabTitle: tabTitle
                ),
                scope: OmniSearchScope(kind: "login"),
                limit: clampedLimit
            )
            let response = omniSearch(req)
            return response.hits.compactMap { hit in
                guard let uuid = hit.uuid, let item = itemsByID[uuid], item.kind == .login else { return nil }
                return NativeMessagingMatch(
                    id: item.id,
                    name: item.name,
                    username: item.reprompt ? nil : item.subtitle,
                    host: item.reprompt ? nil : item.host,
                    hasTOTP: item.hasTOTP,
                    reprompt: item.reprompt,
                    score: hit.score,
                    lastUsedMs: hit.lastUsedMs,
                    titleRanges: hit.titleRanges,
                    subtitleRanges: item.reprompt ? [] : hit.subtitleRanges,
                    matchReason: item.reprompt ? nil : hit.matchReason
                )
            }
        }
        let logins = items.filter { $0.kind == .login }
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let tokens = ItemSummary.searchTokens(from: trimmedQuery)
        let titleTokens: [String] = {
            guard let tabTitle else { return [] }
            return tabTitle
                .lowercased()
                .split { !($0.isLetter || $0.isNumber) }
                .map(String.init)
                .filter { $0.count >= 3 }
        }()

        let candidates: [ItemSummary] = tokens.isEmpty ? logins : ItemSummary.matching(trimmedQuery, in: logins)
        let scored = candidates.enumerated().map { index, item -> (index: Int, score: Int, item: ItemSummary) in
            var score = tokens.isEmpty ? 0 : ItemSummary.searchScore(for: item, tokens: tokens, fullQuery: trimmedQuery)
            if let origin {
                let originScore = strictOriginMatchScore(for: item, originURL: origin)
                if originScore > 0 {
                    score += originScore * 10
                }
            }
            if !titleTokens.isEmpty && !item.reprompt {
                let nameLower = item.name.lowercased()
                if titleTokens.contains(where: { nameLower.contains($0) }) {
                    score += 150
                }
            }
            return (index: index, score: score, item: item)
        }
        .sorted { lhs, rhs in
            if lhs.score != rhs.score { return lhs.score > rhs.score }
            return lhs.index < rhs.index
        }

        return scored.prefix(clampedLimit).map { entry in
            let item = entry.item
            return NativeMessagingMatch(
                id: item.id,
                name: item.name,
                username: item.reprompt ? nil : item.subtitle,
                host: item.reprompt ? nil : item.host,
                hasTOTP: item.hasTOTP,
                reprompt: item.reprompt,
                score: entry.score
            )
        }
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

    public static func planDirectFill(
        accessibilityTrusted: Bool,
        hasTargetApp: Bool,
        axResult: UniversalAutofillResult?,
        username: String?,
        password: String?,
        allowSyntheticPaste: Bool = false
    ) -> DirectFillStrategy {
        let cleanPass = password?.isEmpty == false ? password : nil
        let cleanUser = username?.isEmpty == false ? username : nil
        guard let fallbackSecret = cleanPass ?? cleanUser else {
            return .noCredentials
        }
        guard hasTargetApp else {
            return .clipboardFallbackNoTargetApp(text: fallbackSecret)
        }
        guard accessibilityTrusted else {
            return .clipboardFallbackNeedsAccessibility(text: fallbackSecret)
        }
        if case .filledViaAccessibility(let filledUsername, let filledPassword) = axResult {
            return .accessibilityDirect(filledUsername: filledUsername, filledPassword: filledPassword)
        }
        if case .fallbackToClipboard(reason: .crossOriginFrameBlocked) = axResult {
            return .clipboardFallbackAutoPasteDisabled(text: fallbackSecret)
        }
        if allowSyntheticPaste {
            return .pasteWithClipboardRestore(text: fallbackSecret)
        }
        return .clipboardFallbackAutoPasteDisabled(text: fallbackSecret)
    }

    // MARK: - macOS AXUIElement Universal Autofill & Zero-Extension Browser URL Reader

    public static let axTraversalMaxDepth = 28
    public static let axTraversalMaxNodes = 2000

    public static func isWebSearchFieldElement(
        subrole: String?,
        description: String?,
        identifier: String?,
        roleDescription: String?,
        inWebArea: Bool
    ) -> Bool {
        if subrole == "AXSearchField" {
            return true
        }
        guard inWebArea else { return false }
        let roleDesc = (roleDescription ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if roleDesc.contains("search") {
            return true
        }
        let desc = (description ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if desc == "search" || desc.hasPrefix("search ") || desc.contains("searchbox") || desc.contains("search domain") {
            return true
        }
        let ident = (identifier ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if ident.contains("search") {
            return true
        }
        return false
    }

    #if os(macOS)
    #if CLAVIGER_APP_STORE
    public static func isAccessibilityTrusted() -> Bool {
        false
    }

    public static func resolveContext(
        appName: String?,
        bundleID: String?,
        pid: pid_t?,
        extensionTabURL: URL?,
        extensionTabTitle: String?
    ) -> AutofillContext {
        if isKnownBrowser(bundleID: bundleID), let extensionTabURL {
            return AutofillContext(
                appName: appName,
                bundleID: bundleID,
                activeTabURL: extensionTabURL,
                activeTabTitle: extensionTabTitle,
                urlSource: .extensionIPC
            )
        }
        return AutofillContext(
            appName: appName,
            bundleID: bundleID,
            activeTabURL: nil,
            activeTabTitle: nil,
            urlSource: .none
        )
    }

    public static func readFocusedWebAreaURL(for pid: pid_t) -> URL? {
        nil
    }

    public static func readWebAreaURL(for pid: pid_t) -> URL? {
        nil
    }

    public static func readActiveBrowserURL(for pid: pid_t, bundleID: String) -> URL? {
        nil
    }

    public static func focusedElementIsInWebArea(pid: pid_t) -> Bool {
        true
    }

    public static func focusedElementMatchesBrowserOrigin(
        pid: pid_t,
        expectedOrigin: URL,
        authorizedURIRules: [SavedURIRule] = []
    ) -> Bool {
        false
    }

    public static func fillCredentials(
        pid: pid_t,
        username: String?,
        password: String?,
        expectedBrowserOrigin: URL? = nil,
        authorizedURIRules: [SavedURIRule] = []
    ) -> UniversalAutofillResult {
        .fallbackToClipboard(reason: .accessibilityPermissionDenied)
    }
    #else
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
        } else if let pid, let webURL = readWebAreaURL(for: pid) {
            return AutofillContext(
                appName: appName,
                bundleID: bundleID,
                activeTabURL: webURL,
                activeTabTitle: nil,
                urlSource: .accessibilityReader
            )
        }
        return AutofillContext(
            appName: appName,
            bundleID: bundleID,
            activeTabURL: nil,
            activeTabTitle: nil,
            urlSource: .none
        )
    }

    /// Returns the focused element's nearest web area URL after verifying its owning web areas.
    public static func readFocusedWebAreaURL(for pid: pid_t) -> URL? {
        guard AXIsProcessTrusted() else { return nil }
        let appElement = AXUIElementCreateApplication(pid)
        var focusedRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(appElement, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
              let focusedRef,
              CFGetTypeID(focusedRef) == AXUIElementGetTypeID() else {
            return nil
        }
        return verifiedOwningWebAreaURL(of: focusedRef as! AXUIElement)
    }

    /// Reads a web area URL for context ranking, using a bounded window search if focus is inconclusive.
    public static func readWebAreaURL(for pid: pid_t) -> URL? {
        if let focusedURL = readFocusedWebAreaURL(for: pid) {
            return focusedURL
        }
        guard AXIsProcessTrusted() else { return nil }
        let appElement = AXUIElementCreateApplication(pid)
        guard let window = focusedOrFirstWindow(of: appElement) else { return nil }
        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var index = 0
        let maxDepth = 12
        let maxNodes = 350

        while index < queue.count && index < maxNodes {
            let (element, depth) = queue[index]
            index += 1

            if stringAttribute(element, attribute: kAXRoleAttribute as CFString) == "AXWebArea",
               let rawURL = stringOrURLAttribute(element, attribute: kAXURLAttribute as CFString),
               let parsed = normalizeBrowserURL(rawURL) {
                return parsed
            }

            guard depth < maxDepth else { continue }
            for child in childElements(of: element) {
                if queue.count >= maxNodes { break }
                queue.append((child, depth + 1))
            }
        }

        return nil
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

    /// Returns `true` (fail closed) if the focused element is inside an `AXWebArea` OR if
    /// Accessibility cannot verify that the focused element belongs to a native non-web control.
    public static func focusedElementIsInWebArea(pid: pid_t) -> Bool {
        guard AXIsProcessTrusted() else { return true }
        let appElement = AXUIElementCreateApplication(pid)
        var focusedRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(appElement, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
              let focusedRef,
              CFGetTypeID(focusedRef) == AXUIElementGetTypeID() else {
            return true
        }
        return hasWebAreaOrUnverifiableAncestor(focusedRef as! AXUIElement)
    }

    public static func focusedElementMatchesBrowserOrigin(
        pid: pid_t,
        expectedOrigin: URL,
        authorizedURIRules: [SavedURIRule] = []
    ) -> Bool {
        guard AXIsProcessTrusted() else { return false }
        let appElement = AXUIElementCreateApplication(pid)
        var focusedRef: CFTypeRef?
        guard AXUIElementCopyAttributeValue(appElement, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
              let focusedRef,
              CFGetTypeID(focusedRef) == AXUIElementGetTypeID() else {
            return false
        }
        let focusedElement = focusedRef as! AXUIElement
        return owningWebAreasMatchOrigin(
            of: focusedElement,
            expectedOrigin: expectedOrigin,
            authorizedURIRules: authorizedURIRules
        )
    }

    public static func fillCredentials(
        pid: pid_t,
        username: String?,
        password: String?,
        expectedBrowserOrigin: URL? = nil,
        authorizedURIRules: [SavedURIRule] = []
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

        let collected = collectEditableFields(
            in: window,
            expectedBrowserOrigin: expectedBrowserOrigin,
            authorizedURIRules: authorizedURIRules
        )
        let fields = collected.fields
        guard !fields.isEmpty else {
            if collected.blockedCrossOrigin {
                return .fallbackToClipboard(reason: .crossOriginFrameBlocked)
            }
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

    private static func hasWebAreaOrUnverifiableAncestor(_ element: AXUIElement) -> Bool {
        var current: AXUIElement? = element
        var hops = 0
        while let node = current, hops < 40 {
            hops += 1
            let role = stringAttribute(node, attribute: kAXRoleAttribute as CFString)
            if role == "AXWebArea" {
                return true
            }
            if role == (kAXWindowRole as String) || role == (kAXApplicationRole as String) {
                return false
            }
            var parentRef: CFTypeRef?
            guard AXUIElementCopyAttributeValue(node, kAXParentAttribute as CFString, &parentRef) == .success,
                  let parentRef,
                  CFGetTypeID(parentRef) == AXUIElementGetTypeID() else {
                // Incomplete parent walk: fail closed as potentially web-backed.
                return true
            }
            current = (parentRef as! AXUIElement)
        }
        // Exceeded hop cap without reaching AXWindow/AXApplication: fail closed.
        return true
    }

    private static func hasWebAreaAncestor(_ element: AXUIElement) -> Bool {
        hasWebAreaOrUnverifiableAncestor(element)
    }

    private static func owningWebAreasMatchOrigin(
        of element: AXUIElement,
        expectedOrigin: URL,
        authorizedURIRules: [SavedURIRule] = []
    ) -> Bool {
        verifiedOwningWebAreaURL(
            of: element,
            expectedOrigin: expectedOrigin,
            authorizedURIRules: authorizedURIRules
        ) != nil
    }

    private static func verifiedOwningWebAreaURL(
        of element: AXUIElement,
        expectedOrigin: URL? = nil,
        authorizedURIRules: [SavedURIRule] = []
    ) -> URL? {
        var node = element
        var nearestURL: URL?
        for _ in 0..<40 {
            guard let role = stringAttribute(node, attribute: kAXRoleAttribute as CFString) else { return nil }
            // A partial walk cannot rule out another owning web area; reaching AXWindow or AXApplication closes the subtree.
            if role == (kAXWindowRole as String) || role == (kAXApplicationRole as String) {
                return nearestURL
            }
            if role == "AXWebArea" {
                guard let rawURL = stringOrURLAttribute(node, attribute: kAXURLAttribute as CFString),
                      let parsedURL = normalizeBrowserURL(rawURL) else {
                    return nil
                }
                if let origin = expectedOrigin ?? nearestURL, !originsMatch(parsedURL, origin) {
                    return nil
                }
                if !authorizedURIRules.isEmpty &&
                    strictOriginMatchScore(for: authorizedURIRules, originURL: parsedURL) <= 0 {
                    return nil
                }
                nearestURL = nearestURL ?? parsedURL
            }
            var parentRef: CFTypeRef?
            guard AXUIElementCopyAttributeValue(node, kAXParentAttribute as CFString, &parentRef) == .success,
                  let parentRef,
                  CFGetTypeID(parentRef) == AXUIElementGetTypeID() else {
                return nil
            }
            node = parentRef as! AXUIElement
        }
        return nil
    }

    private static func collectEditableFields(
        in window: AXUIElement,
        expectedBrowserOrigin: URL? = nil,
        authorizedURIRules: [SavedURIRule] = []
    ) -> (fields: [CollectedAXField], blockedCrossOrigin: Bool) {
        var result = [CollectedAXField]()
        var blockedCrossOrigin = false
        var queue: [(element: AXUIElement, depth: Int)] = [(window, 0)]
        var index = 0
        let maxDepth = axTraversalMaxDepth
        let maxNodes = axTraversalMaxNodes

        while index < queue.count && index < maxNodes {
            let (element, depth) = queue[index]
            index += 1

            let role = stringAttribute(element, attribute: kAXRoleAttribute as CFString)
            let subrole = stringAttribute(element, attribute: kAXSubroleAttribute as CFString)

            if role == (kAXTextFieldRole as String) || role == "AXSecureTextField" || role == (kAXComboBoxRole as String) {
                let desc = stringAttribute(element, attribute: kAXDescriptionAttribute as CFString)
                let ident = stringAttribute(element, attribute: kAXIdentifierAttribute as CFString)
                let roleDesc = stringAttribute(element, attribute: kAXRoleDescriptionAttribute as CFString)
                let inWebArea = hasWebAreaAncestor(element)
                let isSearch = isWebSearchFieldElement(
                    subrole: subrole,
                    description: desc,
                    identifier: ident,
                    roleDescription: roleDesc,
                    inWebArea: inWebArea
                )
                let isAddressBar = isAddressBarElement(role: role, subrole: subrole, description: desc, identifier: ident)
                let enabled = boolAttribute(element, attribute: kAXEnabledAttribute as CFString) ?? true
                if !isSearch && !isAddressBar && enabled && isValueSettable(element) {
                    if let expectedBrowserOrigin {
                        if !owningWebAreasMatchOrigin(
                            of: element,
                            expectedOrigin: expectedBrowserOrigin,
                            authorizedURIRules: authorizedURIRules
                        ) {
                            blockedCrossOrigin = true
                        } else {
                            let isSecure = role == "AXSecureTextField" || subrole == (kAXSecureTextFieldSubrole as String)
                            let isFocused = boolAttribute(element, attribute: kAXFocusedAttribute as CFString) ?? false
                            result.append(CollectedAXField(element: element, isSecure: isSecure, isFocused: isFocused))
                        }
                    } else if inWebArea {
                        // Fail closed for unrecognized browsers / embedded web views when no origin was verified.
                        blockedCrossOrigin = true
                    } else {
                        let isSecure = role == "AXSecureTextField" || subrole == (kAXSecureTextFieldSubrole as String)
                        let isFocused = boolAttribute(element, attribute: kAXFocusedAttribute as CFString) ?? false
                        result.append(CollectedAXField(element: element, isSecure: isSecure, isFocused: isFocused))
                    }
                }
            }

            guard depth < maxDepth else { continue }
            for child in childElements(of: element) {
                if queue.count >= maxNodes { break }
                queue.append((child, depth + 1))
            }
        }
        return (result, blockedCrossOrigin)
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
    #endif
}
