import Foundation

public enum ClavigerBuildInfo {
    public static var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.3.0"
    }

    public static var buildNumber: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
    }

    public static var gitSHA: String {
        Bundle.main.object(forInfoDictionaryKey: "ClavigerBuildSHA") as? String ?? ""
    }

    public static var displayString: String {
        if gitSHA.isEmpty {
            return "v\(version) · Build #\(buildNumber)"
        }
        return "v\(version) · Build #\(buildNumber) · \(gitSHA)"
    }
}
