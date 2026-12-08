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

        if lowered.hasPrefix("otpauth://") {
            guard let components = URLComponents(string: trimmed),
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
            let parts = label.split(separator: ":", maxSplits: 1).map {
                String($0).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            let labelIssuer = parts.count == 2 ? parts[0] : nil
            let account = parts.count == 2 ? parts[1] : (parts.first?.isEmpty == false ? parts[0] : nil)
            let issuer = query("issuer").flatMap { $0.isEmpty ? nil : $0 } ?? labelIssuer
            let digits = query("digits").flatMap(Int.init) ?? 6
            let period = query("period").flatMap(UInt32.init) ?? 30
            let rawAlg = (query("algorithm") ?? "SHA1").uppercased()
            let algorithm: String
            switch rawAlg {
            case "SHA1", "SHA-1": algorithm = "SHA1"
            case "SHA256", "SHA-256": algorithm = "SHA256"
            case "SHA512", "SHA-512": algorithm = "SHA512"
            default: return nil
            }
            guard (5...8).contains(digits), period > 0 else { return nil }
            return OTPAuthPayload(
                rawValue: trimmed,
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
