import ClavigerCore
import SwiftUI

enum ItemBadgeStyle {
    case solid
    case tinted
}

struct ItemBadgeView: View {
    let name: String
    let host: String?
    let kind: ItemKind
    let size: CGFloat
    var style: ItemBadgeStyle = .solid

    private var color: Color {
        if style == .tinted {
            switch kind {
            case .login: return .blue
            case .note: return .orange
            case .card: return .green
            case .identity: return .purple
            }
        }
        let seed = (host ?? name).lowercased()
        let hash = seed.unicodeScalars.reduce(UInt32(5381)) { ($0 &<< 5) &+ $0 &+ $1.value }
        return ClavigerMetrics.Badge.palette[Int(hash) % ClavigerMetrics.Badge.palette.count]
    }

    private var monogram: String? {
        guard style == .solid else { return nil }
        let source = (host ?? name).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = source.first, first.isLetter || first.isNumber else { return nil }
        return String(first).uppercased()
    }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * ClavigerMetrics.Badge.cornerRatio, style: .continuous)
                .fill(style == .tinted ? color.opacity(ClavigerMetrics.Opacity.badgeTint) : color)
            if let monogram {
                Text(monogram)
                    .font(.system(size: size * ClavigerMetrics.Badge.monogramRatio, weight: .semibold, design: .rounded))
                    .foregroundStyle(.white)
            } else {
                Image(systemName: kind.symbol)
                    .font(.system(size: size * ClavigerMetrics.Badge.glyphRatio, weight: .semibold))
                    .foregroundStyle(style == .tinted ? color : .white)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

extension View {
    func clavigerIconAction(_ spec: ClavigerMetrics.IconSpec = ClavigerMetrics.Icon.action) -> some View {
        self
            .buttonStyle(.borderless)
            .labelStyle(.iconOnly)
            .font(.system(size: spec.size, weight: spec.weight))
            .frame(width: spec.box, height: spec.box)
            .contentShape(Rectangle())
    }
}

struct ClavigerStatusIcon: View {
    let systemName: String

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: ClavigerMetrics.Icon.xs.size, weight: ClavigerMetrics.Icon.xs.weight))
            .frame(width: ClavigerMetrics.Icon.xs.box, height: ClavigerMetrics.Icon.xs.box)
    }
}

struct InlineErrorLabel: View {
    let text: String
    var compact: Bool = false

    var body: some View {
        Label(text, systemImage: "exclamationmark.circle")
            .font(compact ? .caption : .callout)
            .foregroundStyle(.red)
    }
}
