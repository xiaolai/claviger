import Foundation

public enum AutoLockTimeout: Int, CaseIterable, Codable, Sendable, Identifiable {
    case immediate = 0
    case oneMinute = 60
    case fiveMinutes = 300
    case fifteenMinutes = 900

    public var id: Int { rawValue }

    public var label: String {
        switch self {
        case .immediate: L10n("settings.autolock.immediate")
        case .oneMinute: L10n("settings.autolock.1m")
        case .fiveMinutes: L10n("settings.autolock.5m")
        case .fifteenMinutes: L10n("settings.autolock.15m")
        }
    }
}

public struct BackgroundAutoLockTracker: Sendable, Equatable {
    public private(set) var backgroundedAt: Date?

    public init(backgroundedAt: Date? = nil) {
        self.backgroundedAt = backgroundedAt
    }

    /// Records background transition. Returns `true` if the vault should lock immediately.
    public mutating func didEnterBackground(at now: Date = Date(), timeoutSeconds: Int) -> Bool {
        if timeoutSeconds <= 0 {
            backgroundedAt = nil
            return true
        }
        backgroundedAt = now
        return false
    }

    /// Evaluates foreground return. Returns `true` if the app actually entered background and
    /// either immediate lock is enabled or the grace timer expired (or clock moved backward).
    public mutating func shouldLockOnForeground(at now: Date = Date(), timeoutSeconds: Int) -> Bool {
        defer { backgroundedAt = nil }
        guard let backgroundedAt else {
            return false
        }
        if timeoutSeconds <= 0 {
            return true
        }
        let elapsed = now.timeIntervalSince(backgroundedAt)
        return elapsed < 0 || elapsed >= TimeInterval(timeoutSeconds)
    }

    public mutating func reset() {
        backgroundedAt = nil
    }
}
