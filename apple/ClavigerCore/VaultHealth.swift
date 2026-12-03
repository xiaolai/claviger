import CryptoKit
import Foundation

public struct VaultHealthReport: Sendable {
    public static let shortPasswordThreshold = 15

    public let passwordsChecked: Int
    public let reused: [ItemSummary]
    public let short: [ItemSummary]

    init(items: [DecryptedVault.Item]) {
        let key = SymmetricKey(size: .bits256)
        let scanned = items.compactMap { item -> (item: ItemSummary, fingerprint: Data, short: Bool)? in
            guard item.kind == .login, item.organizationId == nil, item.collectionIds?.isEmpty != false,
                  !item.reprompt, let password = item.fields.first(where: { $0.id == "password" })?.value,
                  !password.isEmpty else { return nil }
            // The key and fingerprints are confined to this scan. Compare the original UTF-8 bytes.
            let fingerprint = Data(HMAC<SHA256>.authenticationCode(for: Data(password.utf8), using: key))
            return (item.summary, fingerprint, password.unicodeScalars.prefix(Self.shortPasswordThreshold).count < Self.shortPasswordThreshold)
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
    }
}
