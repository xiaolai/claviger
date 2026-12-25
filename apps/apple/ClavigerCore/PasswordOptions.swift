import Foundation
import SpinaGenerated

public struct PassphraseOptions: Sendable {
    public static let wordCounts = 4...12
    public var words: Int
    public var separator: String
    public var capitalize: Bool

    public init(words: Int = 6, separator: String = "-", capitalize: Bool = false) {
        self.words = words
        self.separator = separator
        self.capitalize = capitalize
    }

    public func generate() throws -> String {
        guard Self.wordCounts.contains(words) else { throw PilotError.unavailable }
        let raw = try NativeSDK.passphrase(words: words)
        if separator == "-" && !capitalize { return raw }
        let parts = raw.split(separator: "-").map { word in
            capitalize ? word.prefix(1).uppercased() + word.dropFirst() : String(word)
        }
        return parts.joined(separator: separator)
    }
}

public struct PasswordOptions: Sendable {
    public var length: Int
    public var uppercase = true
    public var lowercase = true
    public var digits = true
    public var symbols = SpinaDefaults.passwordIncludeSymbols
    public var avoidAmbiguous = false

    public init(length: Int = SpinaDefaults.passwordDefaultLength) { self.length = length }

    public func generate() throws -> String {
        let ambiguous: Set<Character> = ["O", "0", "I", "l", "1"]
        func filter(_ chars: String) -> [Character] {
            avoidAmbiguous ? chars.filter { !ambiguous.contains($0) } : Array(chars)
        }
        let groups = [
            uppercase ? filter("ABCDEFGHIJKLMNOPQRSTUVWXYZ") : [],
            lowercase ? filter("abcdefghijklmnopqrstuvwxyz") : [],
            digits ? filter("0123456789") : [],
            symbols ? Array("!@#$%^&*()-_=+?") : [],
        ].filter { !$0.isEmpty }
        guard (8...128).contains(length), !groups.isEmpty else { throw PilotError.unavailable }
        var rng = SystemRandomNumberGenerator()
        let all = groups.flatMap { $0 }
        var generated = groups.compactMap { $0.randomElement(using: &rng) }
        while generated.count < length {
            if let character = all.randomElement(using: &rng) { generated.append(character) }
        }
        generated.shuffle(using: &rng)
        return String(generated)
    }
}
