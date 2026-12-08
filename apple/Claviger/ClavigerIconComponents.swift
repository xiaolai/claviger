#if os(macOS)
import AppKit
#endif
import ClavigerCore
import SwiftUI

enum ItemBadgeStyle {
    case solid
    case tinted
}

struct BrandIconShape: Shape {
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

struct ItemBadgeView: View {
    @Environment(\.colorScheme) private var colorScheme

    let name: String
    let host: String?
    let kind: ItemKind
    let size: CGFloat
    var style: ItemBadgeStyle = .solid

    private var brandIcon: BrandIcon? {
        guard style == .solid else { return nil }
        return BrandIconResolver.resolve(name: name, host: host)
    }

    private var color: Color {
        if style == .tinted {
            switch kind {
            case .login: return .blue
            case .note: return .orange
            case .card: return .green
            case .identity: return .purple
            case .sshKey: return .teal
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

    private func brandContainerFill(for icon: BrandIcon) -> Color {
        if colorScheme == .dark && icon.isVeryDark {
            return ClavigerMetrics.Badge.brandDarkNeutralFill
        }
        return Color(red: icon.red, green: icon.green, blue: icon.blue)
    }

    private func brandGlyphFill(for icon: BrandIcon) -> Color {
        if colorScheme == .dark && icon.isVeryDark {
            return .white
        }
        return icon.prefersDarkGlyph ? ClavigerMetrics.Badge.brandDarkInk : .white
    }

    var body: some View {
        let cornerRadius = size * ClavigerMetrics.Badge.cornerRatio
        ZStack {
            if let brandIcon {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(brandContainerFill(for: brandIcon))
                BrandIconShape(icon: brandIcon)
                    .fill(brandGlyphFill(for: brandIcon))
                    .frame(
                        width: size * ClavigerMetrics.Badge.brandGlyphRatio,
                        height: size * ClavigerMetrics.Badge.brandGlyphRatio
                    )
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        colorScheme == .dark
                            ? Color.white.opacity(ClavigerMetrics.Badge.brandBorderDarkOpacity)
                            : Color.primary.opacity(ClavigerMetrics.Badge.brandBorderLightOpacity),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
            } else {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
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
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

struct ClavigerIconButton: View {
    @Environment(\.isEnabled) private var isEnabled

    let title: String
    let systemName: String
    var spec: ClavigerMetrics.IconSpec = ClavigerMetrics.Icon.action
    var helpText: String? = nil
    var accessibilityID: String? = nil
    var isEmphasized: Bool = false
    let action: () -> Void

    var body: some View {
        #if os(macOS)
        NativeIconButtonRepresentable(
            title: title,
            systemName: systemName,
            spec: spec,
            helpText: helpText ?? title,
            accessibilityID: accessibilityID ?? title,
            isEmphasized: isEmphasized,
            isEnabled: isEnabled,
            action: action
        )
        .frame(width: spec.box, height: spec.box)
        #else
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: spec.size, weight: spec.weight))
                .frame(width: spec.box, height: spec.box)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .help(helpText ?? title)
        .accessibilityLabel(title)
        #endif
    }
}

#if os(macOS)
private final class ClavigerNativeIconNSButton: NSButton {
    var boxSize: CGFloat = ClavigerMetrics.Icon.action.box
    var isEmphasized = false {
        didSet {
            if oldValue != isEmphasized {
                updateVisualState()
            }
        }
    }
    var lastSymbolKey = ""
    private var isHovered = false
    private var hoverTrackingArea: NSTrackingArea?

    override var intrinsicContentSize: NSSize {
        NSSize(width: boxSize, height: boxSize)
    }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool {
        true
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let existing = hoverTrackingArea {
            removeTrackingArea(existing)
        }
        let area = NSTrackingArea(
            rect: .zero,
            options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        hoverTrackingArea = area
    }

    override func mouseEntered(with event: NSEvent) {
        super.mouseEntered(with: event)
        isHovered = true
        updateVisualState()
    }

    override func mouseExited(with event: NSEvent) {
        super.mouseExited(with: event)
        isHovered = false
        updateVisualState()
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        updateVisualState()
    }

    func updateVisualState() {
        if !isEnabled {
            contentTintColor = .tertiaryLabelColor
        } else {
            contentTintColor = (isHovered || isEmphasized) ? .labelColor : .secondaryLabelColor
        }
        if let layer {
            effectiveAppearance.performAsCurrentDrawingAppearance {
                layer.backgroundColor = (isHovered && isEnabled)
                    ? NSColor.labelColor.withAlphaComponent(ClavigerMetrics.Opacity.surfaceSubtle).cgColor
                    : NSColor.clear.cgColor
            }
        }
    }
}

private struct NativeIconButtonRepresentable: NSViewRepresentable {
    let title: String
    let systemName: String
    let spec: ClavigerMetrics.IconSpec
    let helpText: String
    let accessibilityID: String
    let isEmphasized: Bool
    let isEnabled: Bool
    let action: () -> Void

    final class Coordinator: NSObject {
        var action: () -> Void

        init(action: @escaping () -> Void) {
            self.action = action
        }

        @objc func handleClick(_ sender: Any?) {
            action()
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(action: action)
    }

    func makeNSView(context: Context) -> ClavigerNativeIconNSButton {
        let button = ClavigerNativeIconNSButton(frame: .zero)
        button.isBordered = false
        button.bezelStyle = .inline
        button.imagePosition = .imageOnly
        button.imageScaling = .scaleNone
        button.title = ""
        button.focusRingType = .default
        button.wantsLayer = true
        button.layer?.cornerRadius = ClavigerMetrics.Radius.subtle
        button.setContentHuggingPriority(.required, for: .horizontal)
        button.setContentHuggingPriority(.required, for: .vertical)
        button.setContentCompressionResistancePriority(.required, for: .horizontal)
        button.setContentCompressionResistancePriority(.required, for: .vertical)
        button.target = context.coordinator
        button.action = #selector(Coordinator.handleClick(_:))
        configure(button, coordinator: context.coordinator)
        return button
    }

    func updateNSView(_ button: ClavigerNativeIconNSButton, context: Context) {
        configure(button, coordinator: context.coordinator)
    }

    private func configure(_ button: ClavigerNativeIconNSButton, coordinator: Coordinator) {
        coordinator.action = action
        button.boxSize = spec.box
        button.isEnabled = isEnabled
        button.isEmphasized = isEmphasized
        button.toolTip = helpText
        button.setAccessibilityLabel(title)
        button.setAccessibilityIdentifier(accessibilityID)

        let symbolKey = "\(systemName)|\(spec.size)|\(spec.nsWeight.rawValue)|\(title)"
        if button.lastSymbolKey != symbolKey {
            button.lastSymbolKey = symbolKey
            if let base = NSImage(systemSymbolName: systemName, accessibilityDescription: title) {
                let config = NSImage.SymbolConfiguration(pointSize: spec.size, weight: spec.nsWeight)
                let configured = base.withSymbolConfiguration(config) ?? base
                configured.isTemplate = true
                button.image = configured
            }
        }
        button.updateVisualState()
    }
}
#endif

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
