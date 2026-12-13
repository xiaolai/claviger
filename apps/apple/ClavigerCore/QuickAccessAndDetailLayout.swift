import Foundation

/// Ordered row model for the Main Window Item Inspector `Details` card.
public enum InspectorDetailRow: Equatable, Identifiable, Sendable {
    case field(ItemField)
    case totp

    public var id: String {
        switch self {
        case .field(let field):
            return field.id
        case .totp:
            return "totp"
        }
    }
}

/// Deterministic field ordering for Main Window Item Detail.
///
/// For Login items, always pins the top three high-frequency credentials in fixed priority order:
/// 1. Username (if present)
/// 2. Password (if present)
/// 3. One-Time Code / Verification Code (OTP, if `detail.hasTOTP`)
/// followed by Website (`uri-*`), Notes, and custom fields in their preserved order.
public enum InspectorDetailLayout {
    public static func orderedRows(for detail: ItemDetail) -> [InspectorDetailRow] {
        guard detail.summary.kind == .login else {
            var rows = detail.fields.map(InspectorDetailRow.field)
            if detail.hasTOTP {
                rows.append(.totp)
            }
            return rows
        }

        var rows = [InspectorDetailRow]()
        rows.reserveCapacity(detail.fields.count + (detail.hasTOTP ? 1 : 0))

        var pinnedIndices = Set<Int>()
        if let usernameIdx = detail.fields.firstIndex(where: { $0.id == "username" }) {
            rows.append(.field(detail.fields[usernameIdx]))
            pinnedIndices.insert(usernameIdx)
        }
        if let passwordIdx = detail.fields.firstIndex(where: { $0.id == "password" }) {
            rows.append(.field(detail.fields[passwordIdx]))
            pinnedIndices.insert(passwordIdx)
        }
        if detail.hasTOTP {
            rows.append(.totp)
        }
        for (index, field) in detail.fields.enumerated() where !pinnedIndices.contains(index) {
            rows.append(.field(field))
        }
        return rows
    }
}

/// Live TOTP code snapshot displayed inside Quick Access for the currently selected non-reprompt item.
public struct QuickAccessLiveTOTP: Equatable, Sendable {
    public let code: String
    public let period: Int

    public init(code: String, period: Int = 30) {
        self.code = code
        self.period = max(period, 1)
    }

    /// Formats standard 6-digit (`123 456`) and 8-digit (`1234 5678`) codes for quick scanning.
    public var formattedCode: String {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.count == 6 {
            let split = trimmed.index(trimmed.startIndex, offsetBy: 3)
            return "\(trimmed[..<split]) \(trimmed[split...])"
        }
        if trimmed.count == 8 {
            let split = trimmed.index(trimmed.startIndex, offsetBy: 4)
            return "\(trimmed[..<split]) \(trimmed[split...])"
        }
        return trimmed
    }

    public func remainingSeconds(at date: Date) -> Int {
        let elapsed = Int(date.timeIntervalSince1970) % period
        return period - elapsed
    }

    public func progress(at date: Date) -> Double {
        Double(remainingSeconds(at: date)) / Double(period)
    }
}

/// Deterministic model describing the visible actions for the currently selected Quick Access item.
public struct QuickAccessSelectedActions: Equatable, Sendable {
    public let showsCopyUsername: Bool
    public let showsCopyPassword: Bool
    public let showsCopyOTP: Bool
    public let showsFill: Bool
    public let primaryActionLabel: String
    public let nonLoginCopyLabel: String?
    public let showsOpenInClaviger: Bool
    public let liveTOTP: QuickAccessLiveTOTP?

    public init(
        showsCopyUsername: Bool,
        showsCopyPassword: Bool,
        showsCopyOTP: Bool,
        showsFill: Bool,
        primaryActionLabel: String,
        nonLoginCopyLabel: String?,
        showsOpenInClaviger: Bool = true,
        liveTOTP: QuickAccessLiveTOTP? = nil
    ) {
        self.showsCopyUsername = showsCopyUsername
        self.showsCopyPassword = showsCopyPassword
        self.showsCopyOTP = showsCopyOTP
        self.showsFill = showsFill
        self.primaryActionLabel = primaryActionLabel
        self.nonLoginCopyLabel = nonLoginCopyLabel
        self.showsOpenInClaviger = showsOpenInClaviger
        self.liveTOTP = liveTOTP
    }

    public static func resolve(
        for item: ItemSummary,
        hasUsername: Bool,
        hasPassword: Bool,
        hasTOTP: Bool? = nil,
        liveTOTP: QuickAccessLiveTOTP? = nil
    ) -> QuickAccessSelectedActions {
        let effectiveHasTOTP = hasTOTP ?? item.hasTOTP
        // Fail-closed: never expose a live TOTP code in Quick Access for reprompt-protected items.
        let safeLiveTOTP = (effectiveHasTOTP && !item.reprompt) ? liveTOTP : nil

        switch item.kind {
        case .login:
            let canFill = !item.reprompt
            return QuickAccessSelectedActions(
                showsCopyUsername: hasUsername || item.reprompt,
                showsCopyPassword: hasPassword || item.reprompt,
                showsCopyOTP: effectiveHasTOTP,
                showsFill: canFill,
                primaryActionLabel: canFill ? L10n("common.fill") : L10n("common.copy"),
                nonLoginCopyLabel: nil,
                showsOpenInClaviger: true,
                liveTOTP: safeLiveTOTP
            )
        case .card:
            return QuickAccessSelectedActions(
                showsCopyUsername: false,
                showsCopyPassword: false,
                showsCopyOTP: effectiveHasTOTP,
                showsFill: false,
                primaryActionLabel: L10n("common.copy"),
                nonLoginCopyLabel: L10n("item.kind.card"),
                showsOpenInClaviger: true,
                liveTOTP: safeLiveTOTP
            )
        case .identity:
            return QuickAccessSelectedActions(
                showsCopyUsername: false,
                showsCopyPassword: false,
                showsCopyOTP: effectiveHasTOTP,
                showsFill: false,
                primaryActionLabel: L10n("common.copy"),
                nonLoginCopyLabel: L10n("item.field.email"),
                showsOpenInClaviger: true,
                liveTOTP: safeLiveTOTP
            )
        case .note:
            return QuickAccessSelectedActions(
                showsCopyUsername: false,
                showsCopyPassword: false,
                showsCopyOTP: effectiveHasTOTP,
                showsFill: false,
                primaryActionLabel: L10n("common.copy"),
                nonLoginCopyLabel: L10n("item.field.note"),
                showsOpenInClaviger: true,
                liveTOTP: safeLiveTOTP
            )
        case .sshKey:
            return QuickAccessSelectedActions(
                showsCopyUsername: false,
                showsCopyPassword: false,
                showsCopyOTP: effectiveHasTOTP,
                showsFill: false,
                primaryActionLabel: L10n("common.copy"),
                nonLoginCopyLabel: L10n("qa.short.key"),
                showsOpenInClaviger: true,
                liveTOTP: safeLiveTOTP
            )
        }
    }

    public static func resolve(
        for item: ItemSummary,
        detail: ItemDetail?,
        liveTOTP: QuickAccessLiveTOTP? = nil
    ) -> QuickAccessSelectedActions {
        let hasUsername: Bool
        let hasPassword: Bool
        let hasTOTP: Bool
        if let detail {
            hasUsername = detail.fields.contains { field in
                field.id == "username" && (field.secret || !(field.value ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            hasPassword = detail.fields.contains { $0.id == "password" }
            hasTOTP = detail.hasTOTP
        } else {
            hasUsername = item.subtitle != nil
            hasPassword = item.hasPassword
            hasTOTP = item.hasTOTP
        }
        return resolve(
            for: item,
            hasUsername: hasUsername,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            liveTOTP: liveTOTP
        )
    }
}
