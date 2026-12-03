#if os(iOS)
import SwiftUI
import UIKit
import UniformTypeIdentifiers

enum MobileMetrics {
    enum Spacing {
        static let xxs: CGFloat = 2
        static let xs: CGFloat = 4
        static let tight: CGFloat = 6
        static let sm: CGFloat = 8
        static let md: CGFloat = 12
        static let lg: CGFloat = 16
        static let xl: CGFloat = 24
    }

    enum Radius {
        static let subtle: CGFloat = 6
        static let control: CGFloat = 10
        static let card: CGFloat = 14
        static let pill: CGFloat = 999
    }

    enum Touch {
        static let minTarget: CGFloat = 44
        static let iconSize: CGFloat = 17
        static let chipHeight: CGFloat = 34
    }

    enum Badge {
        static let row: CGFloat = 34
        static let hero: CGFloat = 44
        static let cornerRatio: CGFloat = 0.24
        static let glyphRatio: CGFloat = 0.45
        static let monogramRatio: CGFloat = 0.48
        static let palette: [Color] = [.blue, .teal, .purple, .orange, .pink, .indigo]
    }

    enum TOTP {
        static let ringSize: CGFloat = 28
        static let ringStroke: CGFloat = 2.5
        static let tabletopRingSize: CGFloat = 40
        static let tabletopRingStroke: CGFloat = 3
        static let expiringThresholdSec: Int = 5
    }

    enum LargeType {
        static let cellMinWidth: CGFloat = 40
        static let cellMaxWidth: CGFloat = 52
        static let cellBoxMinHeight: CGFloat = 56
        static let gridSpacing: CGFloat = 10
        static let glyphSize: CGFloat = 26
    }

    enum Clipboard {
        static let defaultClearSeconds: Int = 30
        static let clearOptions: [Int] = [15, 30, 60, 0]
        static let clearSecondsKey = "pref.mobileClipboardClearSeconds"
        static let toastDurationSeconds: Double = 2.2
        static let checkmarkConfirmSeconds: Double = 1.2
    }
}

extension ItemKind {
    var symbol: String {
        switch self {
        case .login: "key.fill"
        case .note: "doc.text.fill"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        }
    }
}

struct MobileItemBadgeView: View {
    let name: String
    let host: String?
    let kind: ItemKind
    let size: CGFloat

    private var color: Color {
        let seed = (host ?? name).lowercased()
        let hash = seed.unicodeScalars.reduce(UInt32(5381)) { ($0 &<< 5) &+ $0 &+ $1.value }
        return MobileMetrics.Badge.palette[Int(hash) % MobileMetrics.Badge.palette.count]
    }

    private var monogram: String? {
        let source = (host ?? name).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = source.first, first.isLetter || first.isNumber else { return nil }
        return String(first).uppercased()
    }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * MobileMetrics.Badge.cornerRatio, style: .continuous)
                .fill(color.gradient)
            if let monogram {
                Text(monogram)
                    .font(.system(size: size * MobileMetrics.Badge.monogramRatio, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white)
            } else {
                Image(systemName: kind.symbol)
                    .font(.system(size: size * MobileMetrics.Badge.glyphRatio, weight: .semibold))
                    .foregroundStyle(.white)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

struct MobileIconActionButton: View {
    let label: String
    let systemImage: String
    var confirmed: Bool = false
    var role: ButtonRole? = nil
    var tint: Color? = nil
    let action: () -> Void

    var body: some View {
        Button(role: role, action: action) {
            Image(systemName: confirmed ? "checkmark" : systemImage)
                .font(.system(size: MobileMetrics.Touch.iconSize, weight: .medium))
                .foregroundStyle(confirmed ? .green : (tint ?? (role == .destructive ? .red : .accentColor)))
                .frame(width: MobileMetrics.Touch.minTarget, height: MobileMetrics.Touch.minTarget)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(label)
    }
}

struct ColorCodedSecretText: View {
    let value: String
    var font: Font = .body.monospaced()

    var body: some View {
        Text(attributed)
            .font(font)
            .textSelection(.enabled)
    }

    private var attributed: AttributedString {
        var result = AttributedString()
        for ch in value {
            var segment = AttributedString(String(ch))
            if ch.isNumber {
                segment.foregroundColor = .blue
            } else if ch.isLetter {
                segment.foregroundColor = .primary
            } else {
                segment.foregroundColor = .orange
            }
            result.append(segment)
        }
        return result
    }
}

struct MobilePasswordStrengthBar: View {
    let password: String

    private var strength: PasswordStrength {
        PasswordStrength.evaluate(password)
    }

    private var barColor: Color {
        switch strength.level {
        case .veryWeak: .red
        case .weak: .orange
        case .fair: .yellow
        case .strong: .green
        case .excellent: .teal
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(Color.secondary.opacity(0.18))
                    Capsule()
                        .fill(barColor)
                        .frame(width: max(0, proxy.size.width * strength.fraction))
                        .animation(.easeOut(duration: 0.2), value: strength.fraction)
                }
            }
            .frame(height: 5)
            HStack {
                Text(strength.label)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(barColor)
                Spacer()
                Text("\(password.count) chars")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Password strength: \(strength.label)")
    }
}

struct MobileTOTPRingView: View {
    let remaining: Int
    let period: Int
    var size: CGFloat = MobileMetrics.TOTP.ringSize
    var strokeWidth: CGFloat = MobileMetrics.TOTP.ringStroke

    private var progress: Double {
        let safePeriod = max(1, period)
        return max(0, min(1, Double(remaining) / Double(safePeriod)))
    }

    private var expiring: Bool {
        remaining <= MobileMetrics.TOTP.expiringThresholdSec
    }

    var body: some View {
        ZStack {
            Circle()
                .stroke(Color.secondary.opacity(0.2), lineWidth: strokeWidth)
            Circle()
                .trim(from: 0, to: progress)
                .stroke(
                    expiring ? Color.orange : Color.accentColor,
                    style: StrokeStyle(lineWidth: strokeWidth, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 0.35), value: progress)
            Text("\(remaining)")
                .font(.system(size: size * 0.36, weight: .semibold).monospacedDigit())
                .foregroundStyle(expiring ? .orange : .secondary)
        }
        .frame(width: size, height: size)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Code expires in")
        .accessibilityValue("\(remaining) seconds remaining")
    }
}

func formatTOTPCode(_ raw: String) -> String {
    let digits = raw.filter { !$0.isWhitespace }
    switch digits.count {
    case 6:
        return "\(digits.prefix(3)) \(digits.suffix(3))"
    case 8:
        return "\(digits.prefix(4)) \(digits.suffix(4))"
    default:
        return raw
    }
}

struct MobileCopiedToast: View {
    let message: String

    var body: some View {
        HStack(spacing: MobileMetrics.Spacing.sm) {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.green)
            Text(message)
                .font(.subheadline.weight(.medium))
                .lineLimit(1)
        }
        .padding(.horizontal, MobileMetrics.Spacing.lg)
        .padding(.vertical, MobileMetrics.Spacing.md - 2)
        .background(.ultraThickMaterial, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
        )
        .shadow(color: .black.opacity(0.14), radius: 12, y: 4)
        .allowsHitTesting(false)
        .accessibilityIdentifier("CopiedToast")
    }
}

@MainActor
final class MobileClipboardLease {
    static let shared = MobileClipboardLease()
    private var clearTask: Task<Void, Never>?
    private var ownedChangeCount: Int?

    private init() {}

    func copy(_ value: String, clearAfter seconds: Int) {
        clearTask?.cancel()
        clearTask = nil

        let pasteboard = UIPasteboard.general
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if seconds > 0 {
            options[.expirationDate] = Date().addingTimeInterval(TimeInterval(seconds))
        }
        pasteboard.setItems([[UTType.plainText.identifier: value]], options: options)
        let changeCount = pasteboard.changeCount
        ownedChangeCount = changeCount

        if seconds > 0 {
            clearTask = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(seconds)) }
                catch { return }
                guard let self, UIPasteboard.general.changeCount == changeCount else { return }
                UIPasteboard.general.items = []
                self.ownedChangeCount = nil
            }
        }
    }

    func clearIfOwned() {
        clearTask?.cancel()
        clearTask = nil
        if let owned = ownedChangeCount, UIPasteboard.general.changeCount == owned {
            UIPasteboard.general.items = []
        }
        ownedChangeCount = nil
    }
}

struct ClavigerBrandMark: View {
    let size: CGFloat

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.2237, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.08, green: 0.19, blue: 0.34),
                            Color(red: 0.03, green: 0.09, blue: 0.18),
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
            ClavigerKeyholeShape()
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.98, green: 0.97, blue: 0.94),
                            Color(red: 0.89, green: 0.87, blue: 0.82),
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    style: FillStyle(eoFill: true)
                )
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

struct ClavigerKeyholeShape: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 1024.0
        let sy = rect.height / 1024.0
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: rect.minX + x * sx, y: rect.minY + y * sy)
        }

        var path = Path()
        // Outer circle: center (512, 512), radius 378
        path.addEllipse(in: CGRect(
            x: rect.minX + (512 - 378) * sx,
            y: rect.minY + (512 - 378) * sy,
            width: 756 * sx,
            height: 756 * sy
        ))
        // Inner keyhole cutout matching Claviger.icon/Assets/keyhole.svg
        path.move(to: pt(404, 765.8))
        path.addLine(to: pt(451.25, 542.915))
        path.addArc(
            center: pt(512, 414.843),
            radius: 141.75 * min(sx, sy),
            startAngle: .degrees(115.377),
            endAngle: .degrees(64.623),
            clockwise: false
        )
        path.addLine(to: pt(620, 765.8))
        path.closeSubpath()
        return path
    }
}
#endif
