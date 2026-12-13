import Foundation

public struct PasswordStrength: Equatable, Sendable {
    public enum Level: Int, Comparable, Sendable {
        case veryWeak = 0
        case weak = 1
        case fair = 2
        case strong = 3
        case excellent = 4

        public static func < (lhs: Level, rhs: Level) -> Bool {
            lhs.rawValue < rhs.rawValue
        }

        public var label: String {
            switch self {
            case .veryWeak: L10n("strength.very_weak")
            case .weak: L10n("strength.weak")
            case .fair: L10n("strength.fair")
            case .strong: L10n("strength.strong")
            case .excellent: L10n("strength.excellent")
            }
        }
    }

    public let level: Level
    public let estimatedBits: Double
    public let fraction: Double

    public var label: String { level.label }

    public static func evaluate(_ password: String) -> PasswordStrength {
        guard !password.isEmpty else {
            return PasswordStrength(level: .veryWeak, estimatedBits: 0, fraction: 0)
        }
        var pool = 0
        if password.contains(where: \.isLowercase) { pool += 26 }
        if password.contains(where: \.isUppercase) { pool += 26 }
        if password.contains(where: \.isNumber) { pool += 10 }
        if password.contains(where: { !$0.isLetter && !$0.isNumber }) { pool += 32 }
        let uniqueCount = Set(password).count
        let effectiveLength = Double(password.count) * min(1.0, Double(uniqueCount) / Double(max(1, min(password.count, 10))))
        let bits = effectiveLength * log2(Double(max(pool, 1)))

        let level: Level
        switch bits {
        case ..<28: level = .veryWeak
        case 28..<45: level = .weak
        case 45..<65: level = .fair
        case 65..<90: level = .strong
        default: level = .excellent
        }
        let fraction = min(1.0, max(0.08, bits / 100.0))
        return PasswordStrength(level: level, estimatedBits: bits, fraction: fraction)
    }
}
