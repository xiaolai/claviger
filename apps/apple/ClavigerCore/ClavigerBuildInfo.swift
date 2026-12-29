import Foundation

public enum ClavigerBuildInfo {
    public static let fallbackVersion = "1.0.10"
    public static let fallbackBuildNumber = "1"
    public static let authorHandle = "@xiaolai"
    public static let authorURLString = "https://lixiaolai.com"
    public static let authorURL = URL(string: authorURLString)!
    public static let repositoryURLString = "https://github.com/xiaolai/claviger"
    public static let repositoryDisplayName = "github.com/xiaolai/claviger"
    public static let repositoryURL = URL(string: repositoryURLString)!

    public static var version: String {
        let raw = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        return normalized(raw, fallback: fallbackVersion)
    }

    public static var buildNumber: String {
        let raw = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        return normalized(raw, fallback: fallbackBuildNumber)
    }

    public static var gitSHA: String {
        let raw = Bundle.main.object(forInfoDictionaryKey: "ClavigerBuildSHA") as? String
        return (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public static var displayString: String {
        formatDisplayString(version: version, buildNumber: buildNumber, gitSHA: gitSHA)
    }

    public static var compactDisplayString: String {
        formatCompactString(version: version, buildNumber: buildNumber)
    }

    public static var copyableSummary: String {
        formatCopyableSummary(version: version, buildNumber: buildNumber, gitSHA: gitSHA)
    }

    public static func formatDisplayString(version: String, buildNumber: String, gitSHA: String = "") -> String {
        let v = normalized(version, fallback: fallbackVersion)
        let b = normalized(buildNumber, fallback: fallbackBuildNumber)
        let sha = gitSHA.trimmingCharacters(in: .whitespacesAndNewlines)
        if sha.isEmpty {
            return "Version \(v) (Build \(b))"
        }
        return "Version \(v) (Build \(b) · \(sha))"
    }

    public static func formatCompactString(version: String, buildNumber: String) -> String {
        let v = normalized(version, fallback: fallbackVersion)
        let b = normalized(buildNumber, fallback: fallbackBuildNumber)
        return "Version \(v) (\(b))"
    }

    public static func formatCopyableSummary(version: String, buildNumber: String, gitSHA: String = "") -> String {
        "Claviger \(formatDisplayString(version: version, buildNumber: buildNumber, gitSHA: gitSHA))"
    }

    private static func normalized(_ value: String?, fallback: String) -> String {
        let trimmed = (value ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? fallback : trimmed
    }
}
