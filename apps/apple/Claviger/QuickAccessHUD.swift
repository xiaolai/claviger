import AppKit
import ClavigerCore
import SwiftUI

/// Lightweight non-activating floating HUD for Quick Access copy & Accessibility fallback feedback.
@MainActor
final class QuickAccessHUDController {
    static let shared = QuickAccessHUDController()

    private var panel: NSPanel?
    private var hostingView: NSHostingView<QuickAccessHUDView>?
    private var dismissTask: Task<Void, Never>?

    func showMessage(_ message: String, systemImage: String = "checkmark.circle.fill") {
        present(
            message: message,
            systemImage: systemImage,
            actionTitle: nil,
            duration: ClavigerMetrics.HUD.copyDuration,
            onAction: nil
        )
    }

    func showAccessibilityFallback(copiedLabel: String) {
        #if CLAVIGER_APP_STORE
        showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
        #else
        present(
            message: L10n("qa.hud.needs_accessibility_fmt", copiedLabel),
            systemImage: "hand.raised.circle.fill",
            actionTitle: L10n("common.open_settings"),
            duration: ClavigerMetrics.HUD.actionDuration
        ) {
            Self.openAccessibilitySettings()
        }
        #endif
    }

    func dismiss() {
        dismissTask?.cancel()
        dismissTask = nil
        panel?.orderOut(nil)
    }

    #if !CLAVIGER_APP_STORE
    static func openAccessibilitySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }
    #endif

    private func present(
        message: String,
        systemImage: String,
        actionTitle: String?,
        duration: Double,
        onAction: (() -> Void)?
    ) {
        dismissTask?.cancel()

        let hudView = QuickAccessHUDView(
            message: message,
            systemImage: systemImage,
            actionTitle: actionTitle,
            onAction: { [weak self] in
                self?.dismiss()
                onAction?()
            }
        )
        let hudPanel = ensurePanel()
        let hosting = ensureHostingView(for: hudView, in: hudPanel)
        let measured = hosting.fittingSize
        let targetSize = NSSize(
            width: min(ceil(measured.width), ClavigerMetrics.HUD.maxWidth),
            height: max(ceil(measured.height), ClavigerMetrics.HUD.minHeight)
        )

        hudPanel.ignoresMouseEvents = (actionTitle == nil)
        if hudPanel.contentLayoutRect.size != targetSize {
            hudPanel.setContentSize(targetSize)
        }
        hosting.frame = NSRect(origin: .zero, size: targetSize)
        positionOnActiveScreen(hudPanel)
        hudPanel.orderFrontRegardless()

        dismissTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(duration))
            if !Task.isCancelled {
                self?.dismiss()
            }
        }
    }

    private func ensurePanel() -> NSPanel {
        if let existing = panel {
            return existing
        }
        let created = NSPanel(
            contentRect: .zero,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        created.isFloatingPanel = true
        created.becomesKeyOnlyIfNeeded = true
        created.level = .floating
        created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        created.isOpaque = false
        created.backgroundColor = .clear
        created.hasShadow = true
        created.hidesOnDeactivate = false
        panel = created
        return created
    }

    private func ensureHostingView(
        for rootView: QuickAccessHUDView,
        in hudPanel: NSPanel
    ) -> NSHostingView<QuickAccessHUDView> {
        if let existing = hostingView {
            existing.rootView = rootView
            if hudPanel.contentView !== existing {
                hudPanel.contentView = existing
            }
            return existing
        }
        let hosting = NSHostingView(rootView: rootView)
        // Prevent SwiftUI window-sizing constraints from fighting NSNextStepFrame on borderless panels (macOS 27.2.1 DisplayCycle crash).
        hosting.sizingOptions = []
        hosting.translatesAutoresizingMaskIntoConstraints = true
        hosting.autoresizingMask = [.width, .height]
        hosting.wantsLayer = true
        hosting.layer?.backgroundColor = NSColor.clear.cgColor
        hudPanel.contentView = hosting
        hostingView = hosting
        return hosting
    }

    private func positionOnActiveScreen(_ panel: NSPanel) {
        let mouse = NSEvent.mouseLocation
        let screen = NSScreen.screens.first(where: { $0.frame.contains(mouse) }) ?? NSScreen.main ?? NSScreen.screens.first
        guard let visible = screen?.visibleFrame else { return }
        let size = panel.frame.size
        let x = visible.midX - size.width / 2
        let y = visible.minY + ClavigerMetrics.HUD.bottomOffset
        panel.setFrameOrigin(NSPoint(x: round(x), y: round(y)))
    }
}

private struct QuickAccessHUDView: View {
    let message: String
    let systemImage: String
    let actionTitle: String?
    let onAction: () -> Void

    var body: some View {
        HStack(spacing: ClavigerMetrics.Spacing.sm) {
            Image(systemName: systemImage)
                .foregroundStyle(.secondary)
            Text(message)
                .font(.callout)
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.middle)
            if let actionTitle {
                Button(actionTitle, action: onAction)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
        }
        .padding(.horizontal, ClavigerMetrics.HUD.paddingH)
        .padding(.vertical, ClavigerMetrics.HUD.paddingV)
        .frame(minHeight: ClavigerMetrics.HUD.minHeight)
        .modifier(QuickAccessHUDSurfaceModifier())
        .shadow(
            color: Color.black.opacity(ClavigerMetrics.HUD.shadowOpacity),
            radius: ClavigerMetrics.HUD.shadowRadius,
            y: ClavigerMetrics.HUD.shadowOffsetY
        )
        .padding(ClavigerMetrics.Spacing.sm)
    }
}

private struct QuickAccessHUDSurfaceModifier: ViewModifier {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    func body(content: Content) -> some View {
        let shape = Capsule(style: .continuous)
        if reduceTransparency {
            content
                .background(shape.fill(Color(nsColor: .windowBackgroundColor)))
                .overlay(
                    shape.strokeBorder(
                        Color.primary.opacity(ClavigerMetrics.Opacity.panelBorder),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
                )
        } else if #available(macOS 26, *) {
            content
                .background {
                    Color.clear
                        .glassEffect(.regular, in: shape)
                }
        } else {
            content
                .background(shape.fill(.regularMaterial))
                .overlay(
                    shape.strokeBorder(
                        Color.primary.opacity(ClavigerMetrics.Opacity.panelBorder),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
                )
        }
    }
}
