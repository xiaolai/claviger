#if os(iOS)
import SpinaGenerated
import SwiftUI
import UIKit
import UniformTypeIdentifiers

enum MobileMetrics {
    enum Spacing {
        static let none: CGFloat = ClavigerTokens.Shadow.none
        static let xxs: CGFloat = ClavigerTokens.Space.xxs
        static let xs: CGFloat = ClavigerTokens.Space.xs
        static let tight: CGFloat = ClavigerTokens.Space.tight
        static let sm: CGFloat = ClavigerTokens.Space.sm
        static let md: CGFloat = ClavigerTokens.Space.md
        static let lg: CGFloat = ClavigerTokens.Space.lg
        static let xl: CGFloat = ClavigerTokens.Space.xl
    }

    enum Inset {
        static let item: CGFloat = 10
        static let toastV: CGFloat = 10
        static let section: CGFloat = 14
        static let screen: CGFloat = 20
        static let screenDouble: CGFloat = 40
        static let compactDetailScrollBottom: CGFloat = 88
    }

    enum Stroke {
        static let hairline: CGFloat = 0.5
    }

    enum Opacity {
        static let borderSubtle: Double = 0.06
        static let toastBorder: Double = 0.08
        static let selectedRow: Double = 0.12
        static let badgeTint: Double = 0.14
        static let toastShadow: Double = 0.14
        static let strengthTrack: Double = 0.18
        static let ringTrack: Double = 0.20
        static let pinDotEmpty: Double = 0.25
    }

    enum Shadow {
        static let toastRadius: CGFloat = 12
        static let toastOffsetY: CGFloat = 4
    }

    enum Animation {
        static let toastDuration: Double = 0.25
        static let strengthDuration: Double = 0.20
        static let totpRingDuration: Double = 0.35
    }

    enum Control {
        static let zero: CGFloat = 0
        static let strengthBarHeight: CGFloat = 5
        static let legendDotSize: CGFloat = 7
        static let pinDotSize: CGFloat = 14
        static let dividerHeight: CGFloat = 18
        static let checklistIconWidth: CGFloat = 24
        static let providerIconSize: CGFloat = 28
        static let providerSearchIconSize: CGFloat = 32
        static let providerButtonMinHeight: CGFloat = 48
        static let keypadButtonSize: CGFloat = 56
        static let brandMarkHero: CGFloat = 64
        static let authMaxWidth: CGFloat = 480
        static let emptyVaultActionMaxWidth: CGFloat = 240
        static let notesMinLines: Int = 3
        static let notesMaxLines: Int = 8
        static let brandCornerRatio: CGFloat = 0.2237
        static let totpRingFontRatio: CGFloat = 0.36
    }

    enum Radius {
        static let subtle: CGFloat = 6
        static let control: CGFloat = 10
        static let card: CGFloat = 14
        static let pill: CGFloat = ClavigerTokens.Radius.pill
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
        static let brandGlyphRatio: CGFloat = 0.58
        static let monogramRatio: CGFloat = 0.48
        static let brandBorderLightOpacity: Double = 0.10
        static let brandBorderDarkOpacity: Double = 0.16
        static let brandDarkNeutralFill = Color(red: 43.0 / 255.0, green: 48.0 / 255.0, blue: 58.0 / 255.0)
        static let brandDarkInk = Color(red: 17.0 / 255.0, green: 24.0 / 255.0, blue: 39.0 / 255.0)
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
        static let defaultClearSeconds: Int = SpinaDefaults.clipboardClearSeconds
        static let clearOptions: [Int] = [15, 30, 60, 0]
        static let clearSecondsKey = "pref.mobileClipboardClearSeconds"
        static let toastDurationSeconds: Double = 2.2
        static let checkmarkConfirmSeconds: Double = 1.2
    }

    enum AutoLock {
        static let defaultSeconds: Int = AutoLockTimeout.fiveMinutes.rawValue
        static let secondsKey = "pref.mobileAutoLockSeconds"
    }

    enum Typography {
        static let favoriteIconSize: CGFloat = 20
        static let generatorOutputSize: CGFloat = 21
        static let detailTOTPSize: CGFloat = 24
        static let tabletopTOTPSize: CGFloat = ClavigerTokens.FontSize.title
    }
}

extension ItemKind {
    var symbol: String {
        switch self {
        case .login: "key.fill"
        case .note: "doc.text.fill"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        case .sshKey: "terminal.fill"
        }
    }
}

private struct MobileBrandIconShape: Shape {
    let icon: BrandIcon

    func path(in rect: CGRect) -> Path {
        guard let cgPath = SVGPathParser.cachedPath(for: icon) else {
            return Path()
        }
        let scale = min(rect.width, rect.height) / 24.0
        let dx = rect.minX + (rect.width - 24.0 * scale) / 2.0
        let dy = rect.minY + (rect.height - 24.0 * scale) / 2.0
        var transform = CGAffineTransform(translationX: dx, y: dy).scaledBy(x: scale, y: scale)
        if let scaled = cgPath.copy(using: &transform) {
            return Path(scaled)
        }
        return Path(cgPath)
    }
}

struct MobileItemBadgeView: View {
    @Environment(\.colorScheme) private var colorScheme

    let name: String
    let host: String?
    let kind: ItemKind
    let size: CGFloat

    private var brandIcon: BrandIcon? {
        BrandIconResolver.resolve(name: name, host: host)
    }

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

    private func brandContainerFill(for icon: BrandIcon) -> Color {
        if colorScheme == .dark && icon.isVeryDark {
            return MobileMetrics.Badge.brandDarkNeutralFill
        }
        return Color(red: icon.red, green: icon.green, blue: icon.blue)
    }

    private func brandGlyphFill(for icon: BrandIcon) -> Color {
        if colorScheme == .dark && icon.isVeryDark {
            return .white
        }
        return icon.prefersDarkGlyph ? MobileMetrics.Badge.brandDarkInk : .white
    }

    var body: some View {
        let cornerRadius = size * MobileMetrics.Badge.cornerRatio
        ZStack {
            if let brandIcon {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(brandContainerFill(for: brandIcon))
                MobileBrandIconShape(icon: brandIcon)
                    .fill(brandGlyphFill(for: brandIcon))
                    .frame(
                        width: size * MobileMetrics.Badge.brandGlyphRatio,
                        height: size * MobileMetrics.Badge.brandGlyphRatio
                    )
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        colorScheme == .dark
                            ? Color.white.opacity(MobileMetrics.Badge.brandBorderDarkOpacity)
                            : Color.primary.opacity(MobileMetrics.Badge.brandBorderLightOpacity),
                        lineWidth: MobileMetrics.Stroke.hairline
                    )
            } else {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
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
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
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
                        .fill(Color.secondary.opacity(MobileMetrics.Opacity.strengthTrack))
                    Capsule()
                        .fill(barColor)
                        .frame(width: max(MobileMetrics.Control.zero, proxy.size.width * strength.fraction))
                        .animation(reduceMotion ? nil : .easeOut(duration: MobileMetrics.Animation.strengthDuration), value: strength.fraction)
                }
            }
            .frame(height: MobileMetrics.Control.strengthBarHeight)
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
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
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
                .stroke(Color.secondary.opacity(MobileMetrics.Opacity.ringTrack), lineWidth: strokeWidth)
            Circle()
                .trim(from: 0, to: progress)
                .stroke(
                    expiring ? Color.orange : Color.accentColor,
                    style: StrokeStyle(lineWidth: strokeWidth, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
                .animation(reduceMotion ? nil : .linear(duration: MobileMetrics.Animation.totpRingDuration), value: progress)
            Text("\(remaining)")
                .font(.system(size: size * MobileMetrics.Control.totpRingFontRatio, weight: .semibold).monospacedDigit())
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
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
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
        .padding(.vertical, MobileMetrics.Inset.toastV)
        .modifier(MobileToastSurfaceModifier(reduceTransparency: reduceTransparency))
        .shadow(
            color: .black.opacity(MobileMetrics.Opacity.toastShadow),
            radius: MobileMetrics.Shadow.toastRadius,
            y: MobileMetrics.Shadow.toastOffsetY
        )
        .allowsHitTesting(false)
        .accessibilityIdentifier("CopiedToast")
    }
}

private struct MobileToastSurfaceModifier: ViewModifier {
    let reduceTransparency: Bool

    func body(content: Content) -> some View {
        let shape = Capsule()
        if reduceTransparency {
            content
                .background(Color(uiColor: .secondarySystemBackground), in: shape)
                .overlay(
                    shape.strokeBorder(
                        Color.primary.opacity(MobileMetrics.Opacity.toastBorder),
                        lineWidth: MobileMetrics.Stroke.hairline
                    )
                )
        } else if #available(iOS 26, *) {
            content.glassEffect(.regular, in: shape)
        } else {
            content
                .background(.ultraThickMaterial, in: shape)
                .overlay(
                    shape.strokeBorder(
                        Color.primary.opacity(MobileMetrics.Opacity.toastBorder),
                        lineWidth: MobileMetrics.Stroke.hairline
                    )
                )
        }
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
            RoundedRectangle(cornerRadius: size * MobileMetrics.Control.brandCornerRatio, style: .continuous)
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
