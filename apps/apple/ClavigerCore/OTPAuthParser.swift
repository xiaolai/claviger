import Foundation
#if canImport(CoreGraphics) && canImport(Vision)
import CoreGraphics
import Vision
#endif

public struct OTPAuthPayload: Equatable, Sendable {
    public let rawValue: String
    public let type: String
    public let secret: String
    public let issuer: String?
    public let account: String?
    public let digits: Int
    public let period: UInt32
    public let algorithm: String

    public var suggestedName: String {
        if let issuer = issuer?.trimmingCharacters(in: .whitespacesAndNewlines), !issuer.isEmpty {
            return issuer
        }
        if let account = account?.trimmingCharacters(in: .whitespacesAndNewlines), !account.isEmpty {
            return account
        }
        return ""
    }

    public static func parse(_ url: URL) -> OTPAuthPayload? {
        guard let scheme = url.scheme?.lowercased(),
              scheme == "otpauth" || scheme == "apple-otpauth" else {
            return nil
        }
        return parse(url.absoluteString)
    }

    public static func parse(_ input: String) -> OTPAuthPayload? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let lowered = trimmed.lowercased()
        if lowered.hasPrefix("steam://") {
            let secretPart = String(trimmed.dropFirst("steam://".count))
            guard let normalizedSecret = normalizeBase32(secretPart) else { return nil }
            return OTPAuthPayload(
                rawValue: trimmed,
                type: "steam",
                secret: normalizedSecret,
                issuer: "Steam",
                account: nil,
                digits: 5,
                period: 30,
                algorithm: "SHA1"
            )
        }

        if lowered.hasPrefix("otpauth://") || lowered.hasPrefix("apple-otpauth://") {
            let canonicalURI: String
            if lowered.hasPrefix("apple-otpauth://") {
                canonicalURI = "otpauth://" + trimmed.dropFirst("apple-otpauth://".count)
            } else {
                canonicalURI = "otpauth://" + trimmed.dropFirst("otpauth://".count)
            }
            guard let components = URLComponents(string: canonicalURI),
                  components.scheme?.lowercased() == "otpauth",
                  let otpType = components.host?.lowercased(),
                  otpType == "totp" || otpType == "hotp" else {
                return nil
            }
            let queryItems = components.queryItems ?? []
            func query(_ name: String) -> String? {
                queryItems.first { $0.name.lowercased() == name }?.value
            }
            guard let rawSecret = query("secret"),
                  let normalizedSecret = normalizeBase32(rawSecret) else {
                return nil
            }
            let label = components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            let parts = label.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map {
                String($0).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let labelIssuer: String?
            let account: String?
            if parts.count == 2 {
                labelIssuer = parts[0].isEmpty ? nil : parts[0]
                account = parts[1].isEmpty ? nil : parts[1]
            } else {
                labelIssuer = nil
                account = parts.first.flatMap { $0.isEmpty ? nil : $0 }
            }
            let issuer = query("issuer")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .flatMap { $0.isEmpty ? nil : $0 } ?? labelIssuer

            let digits: Int
            if let rawDigits = query("digits")?.trimmingCharacters(in: .whitespacesAndNewlines), !rawDigits.isEmpty {
                guard let parsedDigits = Int(rawDigits), (5...8).contains(parsedDigits) else { return nil }
                digits = parsedDigits
            } else {
                digits = 6
            }

            let period: UInt32
            if let rawPeriod = query("period")?.trimmingCharacters(in: .whitespacesAndNewlines), !rawPeriod.isEmpty {
                guard let parsedPeriod = UInt32(rawPeriod), parsedPeriod > 0 else { return nil }
                period = parsedPeriod
            } else {
                period = 30
            }

            let rawAlg = (query("algorithm")?.trimmingCharacters(in: .whitespacesAndNewlines))
                .flatMap { $0.isEmpty ? nil : $0.uppercased() } ?? "SHA1"
            let algorithm: String
            switch rawAlg {
            case "SHA1", "SHA-1": algorithm = "SHA1"
            case "SHA256", "SHA-256": algorithm = "SHA256"
            case "SHA512", "SHA-512": algorithm = "SHA512"
            default: return nil
            }
            return OTPAuthPayload(
                rawValue: canonicalURI,
                type: otpType,
                secret: normalizedSecret,
                issuer: issuer,
                account: account,
                digits: digits,
                period: period,
                algorithm: algorithm
            )
        }

        guard let normalizedSecret = normalizeBase32(trimmed) else { return nil }
        return OTPAuthPayload(
            rawValue: normalizedSecret,
            type: "totp",
            secret: normalizedSecret,
            issuer: nil,
            account: nil,
            digits: 6,
            period: 30,
            algorithm: "SHA1"
        )
    }

    public static func previewCode(for input: String, at time: Date = .now) -> ItemCode? {
        guard let parsed = parse(input), parsed.type != "hotp" else { return nil }
        return try? NativeSDK.totp(seed: parsed.rawValue, at: time)
    }

    private static func normalizeBase32(_ raw: String) -> String? {
        let stripped = raw
            .uppercased()
            .filter { !$0.isWhitespace && $0 != "-" }
        let unpadded = stripped.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        guard unpadded.count >= 8,
              unpadded.utf8.allSatisfy({ (65...90).contains($0) || (50...55).contains($0) }) else {
            return nil
        }
        return unpadded
    }

    #if canImport(CoreGraphics) && canImport(Vision)
    public static func extractQRPayload(from image: CGImage) -> OTPAuthPayload? {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(cgImage: image, options: [:])
        do {
            try handler.perform([request])
        } catch {
            return nil
        }
        for observation in request.results ?? [] {
            if let text = observation.payloadStringValue, let parsed = parse(text) {
                return parsed
            }
        }
        return nil
    }
    #endif
}
