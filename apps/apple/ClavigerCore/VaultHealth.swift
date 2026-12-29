import CClavigerSDK
import CryptoKit
import Foundation

public struct WatchtowerHTTPFinding: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let item: ItemSummary
    public let uri: String

    public init(item: ItemSummary, uri: String) {
        self.id = item.id
        self.item = item
        self.uri = uri
    }
}

public struct WatchtowerCardFinding: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let item: ItemSummary
    public let expMonth: Int
    public let expYear: Int
    public let expired: Bool

    public init(item: ItemSummary, expMonth: Int, expYear: Int, expired: Bool) {
        self.id = item.id
        self.item = item
        self.expMonth = expMonth
        self.expYear = expYear
        self.expired = expired
    }

    public var expiryLabel: String {
        String(format: "%02d/%d", expMonth, expYear)
    }
}

public struct WatchtowerTwoFactorFinding: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let item: ItemSummary
    public let domain: String

    public init(item: ItemSummary, domain: String) {
        self.id = item.id
        self.item = item
        self.domain = domain
    }
}

public struct WatchtowerBreachFinding: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let item: ItemSummary
    public let breachCount: Int

    public init(item: ItemSummary, breachCount: Int) {
        self.id = item.id
        self.item = item
        self.breachCount = breachCount
    }
}

public struct HIBPPrefixSuffix: Codable, Equatable, Sendable {
    public let prefix: String
    public let suffix: String

    public init(prefix: String, suffix: String) {
        self.prefix = prefix
        self.suffix = suffix
    }
}

public enum WatchtowerHIBP {
    /// Computes the 5-character uppercase SHA-1 prefix and 35-character suffix locally via Rust FFI.
    public static func prefixSuffix(for password: String) -> HIBPPrefixSuffix? {
        guard !password.isEmpty, let bytes = password.data(using: .utf8) else { return nil }
        var outLen: Int = 0
        let rawPtr: UnsafeMutablePointer<UInt8>? = bytes.withUnsafeBytes { buf in
            claviger_hibp_prefix_sha1(buf.bindMemory(to: UInt8.self).baseAddress, buf.count, &outLen)
        }
        guard let rawPtr, outLen > 0 else { return nil }
        defer { claviger_sdk_release(rawPtr, outLen) }
        let data = Data(bytes: rawPtr, count: outLen)
        return try? JSONDecoder().decode(HIBPPrefixSuffix.self, from: data)
    }

    /// Parses a Pwned Passwords `/range/<prefix>` response (`SUFFIX:COUNT` per line).
    public static func parseRangeResponse(_ responseText: String, matchingSuffix suffix: String) -> Int {
        let target = suffix.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard target.count == 35 else { return 0 }
        for rawLine in responseText.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let colon = line.firstIndex(of: ":") else { continue }
            let candidate = line[..<colon].uppercased()
            if candidate == target {
                let countStr = line[line.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
                return Int(countStr) ?? 0
            }
        }
        return 0
    }

    /// Opt-in HIBP k-anonymity check across personal logins (excluding reprompt items).
    /// Sends ONLY 5-char uppercase SHA-1 prefixes to `https://api.pwnedpasswords.com/range/<prefix>`.
    /// Never transmits full hashes, plaintext passwords, or website domains.
    static func checkBreaches(
        items: [DecryptedVault.Item],
        folderNames: [UUID: String] = [:],
        collectionNames: [UUID: String] = [:],
        fetchPrefix: @Sendable (String) async throws -> String
    ) async throws -> [WatchtowerBreachFinding] {
        struct ScannedLogin {
            let summary: ItemSummary
            let prefix: String
            let suffix: String
        }
        var scanned = [ScannedLogin]()
        var prefixes = Set<String>()
        for item in items {
            guard item.kind == .login,
                  item.organizationId == nil,
                  item.collectionIds?.isEmpty != false,
                  !item.reprompt,
                  let password = item.fields.first(where: { $0.id == "password" })?.value,
                  !password.isEmpty,
                  let hash = prefixSuffix(for: password) else {
                continue
            }
            prefixes.insert(hash.prefix)
            scanned.append(ScannedLogin(
                summary: item.summary(folderNames: folderNames, collectionNames: collectionNames),
                prefix: hash.prefix,
                suffix: hash.suffix
            ))
        }

        var rangeCache = [String: String]()
        for prefix in prefixes.sorted() {
            rangeCache[prefix] = try await fetchPrefix(prefix)
        }

        var findings = [WatchtowerBreachFinding]()
        for entry in scanned {
            guard let rangeText = rangeCache[entry.prefix] else { continue }
            let count = parseRangeResponse(rangeText, matchingSuffix: entry.suffix)
            if count > 0 {
                findings.append(WatchtowerBreachFinding(item: entry.summary, breachCount: count))
            }
        }
        return findings.sorted {
            if $0.breachCount != $1.breachCount { return $0.breachCount > $1.breachCount }
            return $0.item.name.localizedStandardCompare($1.item.name) == .orderedAscending
        }
    }

    public static func defaultFetchPrefix(_ prefix: String) async throws -> String {
        let clean = prefix.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard clean.count == 5, clean.allSatisfy({ $0.isHexDigit }),
              let url = URL(string: "https://api.pwnedpasswords.com/range/\(clean)") else {
            throw URLError(.badURL)
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 15
        request.setValue("true", forHTTPHeaderField: "Add-Padding")
        request.setValue("Claviger-Watchtower/1.0", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let text = String(data: data, encoding: .utf8) else {
            throw URLError(.badServerResponse)
        }
        return text
    }
}

public struct VaultHealthReport: Sendable {
    public static let shortPasswordThreshold = 15

    public let passwordsChecked: Int
    public let reused: [ItemSummary]
    public let short: [ItemSummary]
    public let weak: [ItemSummary]
    public let insecureHTTP: [WatchtowerHTTPFinding]
    public let expiringCards: [WatchtowerCardFinding]
    public let twoFactorEligible: [WatchtowerTwoFactorFinding]
    public let score: Int

    public init(
        passwordsChecked: Int,
        reused: [ItemSummary],
        short: [ItemSummary],
        weak: [ItemSummary],
        insecureHTTP: [WatchtowerHTTPFinding],
        expiringCards: [WatchtowerCardFinding],
        twoFactorEligible: [WatchtowerTwoFactorFinding],
        score: Int
    ) {
        self.passwordsChecked = passwordsChecked
        self.reused = reused
        self.short = short
        self.weak = weak
        self.insecureHTTP = insecureHTTP
        self.expiringCards = expiringCards
        self.twoFactorEligible = twoFactorEligible
        self.score = score
    }

    public var totalFindingsCount: Int {
        reused.count + weak.count + short.count + insecureHTTP.count + expiringCards.count + twoFactorEligible.count
    }

    private struct RawIDRef: Decodable {
        let id: String
    }
    private struct RawHTTPRef: Decodable {
        let id: String
        let uri: String
    }
    private struct RawCardRef: Decodable {
        let id: String
        let expMonth: Int
        let expYear: Int
        let status: String
    }
    private struct RawTwoFactorRef: Decodable {
        let id: String
        let domain: String
    }
    private struct RawWatchtowerPayload: Decodable {
        let passwordsChecked: Int
        let reused: [RawIDRef]
        let short: [RawIDRef]
        let weak: [RawIDRef]
        let insecureHttp: [RawHTTPRef]
        let expiringCards: [RawCardRef]
        let twoFactorEligible: [RawTwoFactorRef]
        let score: Int
    }

    init(
        items: [DecryptedVault.Item],
        folderNames: [UUID: String] = [:],
        collectionNames: [UUID: String] = [:],
        now: Date = Date()
    ) {
        let summariesByID = Dictionary(
            uniqueKeysWithValues: items.map { ($0.id.uuidString.lowercased(), $0.summary(folderNames: folderNames, collectionNames: collectionNames)) }
        )

        if let native = Self.runNativeWatchtower(items: items, now: now) {
            passwordsChecked = native.passwordsChecked
            reused = Self.resolveSummaries(native.reused.map(\.id), lookup: summariesByID)
            short = Self.resolveSummaries(native.short.map(\.id), lookup: summariesByID)
            weak = Self.resolveSummaries(native.weak.map(\.id), lookup: summariesByID)
            insecureHTTP = native.insecureHttp.compactMap { entry in
                guard let summary = summariesByID[entry.id.lowercased()] else { return nil }
                return WatchtowerHTTPFinding(item: summary, uri: entry.uri)
            }.sorted { $0.item.name.localizedStandardCompare($1.item.name) == .orderedAscending }
            expiringCards = native.expiringCards.compactMap { entry in
                guard let summary = summariesByID[entry.id.lowercased()] else { return nil }
                return WatchtowerCardFinding(
                    item: summary,
                    expMonth: entry.expMonth,
                    expYear: entry.expYear,
                    expired: entry.status == "expired"
                )
            }.sorted {
                if $0.expired != $1.expired { return $0.expired }
                return $0.item.name.localizedStandardCompare($1.item.name) == .orderedAscending
            }
            twoFactorEligible = native.twoFactorEligible.compactMap { entry in
                guard let summary = summariesByID[entry.id.lowercased()] else { return nil }
                return WatchtowerTwoFactorFinding(item: summary, domain: entry.domain)
            }.sorted { $0.item.name.localizedStandardCompare($1.item.name) == .orderedAscending }
            score = native.score
            return
        }

        // Local fallback if native serialization fails.
        let key = SymmetricKey(size: .bits256)
        let scanned = items.compactMap { item -> (item: ItemSummary, fingerprint: Data, short: Bool)? in
            guard item.kind == .login, item.organizationId == nil, item.collectionIds?.isEmpty != false,
                  !item.reprompt, let password = item.fields.first(where: { $0.id == "password" })?.value,
                  !password.isEmpty else { return nil }
            let fingerprint = Data(HMAC<SHA256>.authenticationCode(for: Data(password.utf8), using: key))
            return (
                item.summary(folderNames: folderNames, collectionNames: collectionNames),
                fingerprint,
                password.unicodeScalars.prefix(Self.shortPasswordThreshold).count < Self.shortPasswordThreshold
            )
        }
        var counts = [Data: Int]()
        for item in scanned { counts[item.fingerprint, default: 0] += 1 }
        let ordered = scanned.sorted {
            let order = $0.item.name.localizedStandardCompare($1.item.name)
            return order == .orderedSame ? $0.item.id.uuidString < $1.item.id.uuidString : order == .orderedAscending
        }
        passwordsChecked = scanned.count
        reused = ordered.compactMap { counts[$0.fingerprint, default: 0] > 1 ? $0.item : nil }
        short = ordered.compactMap { $0.short ? $0.item : nil }
        weak = []
        insecureHTTP = []
        expiringCards = []
        twoFactorEligible = []
        score = max(0, 100 - reused.count * 10 - short.count * 5)
    }

    private static func resolveSummaries(_ ids: [String], lookup: [String: ItemSummary]) -> [ItemSummary] {
        ids.compactMap { lookup[$0.lowercased()] }.sorted {
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id.uuidString < $1.id.uuidString : order == .orderedAscending
        }
    }

    private static func runNativeWatchtower(items: [DecryptedVault.Item], now: Date) -> RawWatchtowerPayload? {
        let serialized: [[String: Any]] = items.map { item in
            var obj: [String: Any] = [
                "id": item.id.uuidString.lowercased(),
                "name": item.name,
                "kind": item.kind.rawValue,
                "reprompt": item.reprompt,
                "fields": item.fields.map { f -> [String: Any] in
                    ["id": f.id, "label": f.label, "value": f.value, "secret": f.secret]
                },
            ]
            obj["organizationId"] = item.organizationId ?? NSNull()
            obj["collectionIds"] = item.collectionIds?.map { $0.uuidString.lowercased() } ?? []
            if let totp = item.totp { obj["totp"] = totp }
            if let uris = item.credentialURIs {
                obj["credentialURIs"] = uris.map { ["uri": $0.uri] }
            }
            if let pks = item.fido2Credentials, !pks.isEmpty {
                obj["fido2Credentials"] = pks.map { ["credentialId": $0.credentialId] }
            }
            return obj
        }
        guard let jsonBytes = try? JSONSerialization.data(withJSONObject: serialized) else { return nil }
        var outLen: Int = 0
        let epochSecs = Int64(now.timeIntervalSince1970)
        let rawPtr: UnsafeMutablePointer<UInt8>? = jsonBytes.withUnsafeBytes { buf in
            claviger_watchtower_audit_json(buf.bindMemory(to: UInt8.self).baseAddress, buf.count, epochSecs, &outLen)
        }
        guard let rawPtr, outLen > 0 else { return nil }
        defer { claviger_sdk_release(rawPtr, outLen) }
        let outData = Data(bytes: rawPtr, count: outLen)
        return try? JSONDecoder().decode(RawWatchtowerPayload.self, from: outData)
    }
}
