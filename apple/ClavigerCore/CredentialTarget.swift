import AuthenticationServices
import Foundation

public enum CredentialTarget: Sendable, Equatable {
    case url(String)
    case domain(String)

    public init?(systemServices: [ASCredentialServiceIdentifier]) {
        // A lower-priority hint must not widen the most specific service.
        guard let service = systemServices.first else { return nil }
        if service.type == .URL {
            guard CredentialURI.HTTPSAddress(service.identifier) != nil else { return nil }
            self = .url(service.identifier)
        } else {
            guard service.type == .domain,
                  CredentialURI.HTTPSAddress.validHost(service.identifier) else { return nil }
            self = .domain(service.identifier.lowercased())
        }
    }

    public var serviceLabel: String? {
        switch self {
        case .url(let value):
            guard let address = CredentialURI.HTTPSAddress(value) else { return nil }
            return address.port == 443 ? address.host : "\(address.host):\(address.port)"
        case .domain(let value):
            return CredentialURI.HTTPSAddress.validHost(value) ? value.lowercased() : nil
        }
    }
}

public struct CredentialCandidate: Decodable, Sendable, Equatable {
    public let id: UUID
    public let title: String
    public let requiresPassword: Bool

    static func labelled(_ candidates: [Self]) -> [(candidate: Self, label: String)] {
        let counts = Dictionary(grouping: candidates, by: \.title).mapValues(\.count)
        var ordinal: [String: Int] = [:]
        return candidates.map { candidate in
            guard let count = counts[candidate.title], count > 1 else { return (candidate, candidate.title) }
            ordinal[candidate.title, default: 0] += 1
            return (candidate, "\(candidate.title) (\(ordinal[candidate.title, default: 0]) of \(count))")
        }
    }
}

public struct ProviderPassword: Sendable, Equatable {
    public let username: String
    public let password: String
}

struct CredentialURI: Decodable, Sendable {
    let uri: String
    let match: Int?

    func matches(_ target: CredentialTarget) -> Bool {
        guard let saved = HTTPSAddress(uri) else { return false }
        switch (match, target) {
        case (1?, .url(let incoming)):
            guard let requested = HTTPSAddress(incoming) else { return false }
            return saved.host == requested.host && saved.port == requested.port
        case (1?, .domain(let incoming)):
            guard HTTPSAddress.validHost(incoming), saved.port == 443 else { return false }
            return saved.host == incoming.lowercased()
        case (3?, .url(let incoming)):
            guard let requested = HTTPSAddress(incoming) else { return false }
            return saved == requested
        default:
            return false
        }
    }

    struct HTTPSAddress: Equatable {
        let host: String
        let port: Int
        let path: String
        let query: String?
        let fragment: String?

        init?(_ value: String) {
            guard !value.isEmpty, !value.contains(where: { $0.isWhitespace || $0 == "\\" }),
                  let address = URLComponents(string: value), address.scheme?.lowercased() == "https",
                  let host = address.percentEncodedHost, Self.validHost(host),
                  address.user == nil, address.password == nil else { return nil }
            let port = address.port ?? 443
            guard (1...65535).contains(port) else { return nil }
            self.host = host.lowercased()
            self.port = port
            path = address.percentEncodedPath.isEmpty ? "/" : address.percentEncodedPath
            query = address.percentEncodedQuery
            fragment = address.percentEncodedFragment
        }

        static func validHost(_ host: String) -> Bool {
            guard !host.isEmpty, host.utf8.count <= 253 else { return false }
            return host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
                !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-"
                    && label.utf8.allSatisfy { byte in
                        (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || byte == 45
                    }
            }
        }
    }
}
