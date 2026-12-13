#if os(iOS)
import SwiftUI

struct MobileLargeTypeSheet: View {
    let title: String
    let value: String
    let onCopy: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var copied = false

    private let columns = [
        GridItem(
            .adaptive(
                minimum: MobileMetrics.LargeType.cellMinWidth,
                maximum: MobileMetrics.LargeType.cellMaxWidth
            ),
            spacing: MobileMetrics.Spacing.tight
        )
    ]

    var body: some View {
        NavigationStack {
            VStack(spacing: MobileMetrics.Spacing.none) {
                ScrollView {
                    VStack(alignment: .leading, spacing: MobileMetrics.Spacing.lg) {
                        HStack {
                            Text(L10nPlural("largetype.characters.count", count: value.count))
                                .font(.subheadline.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Spacer()
                            HStack(spacing: MobileMetrics.Spacing.md) {
                                legendDot(L10n("largetype.letters"), color: .primary)
                                legendDot(L10n("largetype.digits"), color: .blue)
                                legendDot(L10n("largetype.symbols"), color: .orange)
                            }
                        }

                        LazyVGrid(columns: columns, alignment: .leading, spacing: MobileMetrics.LargeType.gridSpacing) {
                            ForEach(Array(value.enumerated()), id: \.offset) { index, ch in
                                VStack(spacing: MobileMetrics.Spacing.xxs) {
                                    Text(String(ch))
                                        .font(.system(size: MobileMetrics.LargeType.glyphSize, weight: .bold, design: .monospaced))
                                        .foregroundStyle(color(for: ch))
                                    Text("\(index + 1)")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, minHeight: MobileMetrics.LargeType.cellBoxMinHeight)
                                .background(
                                    RoundedRectangle(cornerRadius: MobileMetrics.Radius.subtle, style: .continuous)
                                        .fill(Color(uiColor: .secondarySystemGroupedBackground))
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: MobileMetrics.Radius.subtle, style: .continuous)
                                        .strokeBorder(
                                            Color.primary.opacity(MobileMetrics.Opacity.borderSubtle),
                                            lineWidth: MobileMetrics.Stroke.hairline
                                        )
                                )
                            }
                        }
                        .clavigerLTRData()
                    }
                    .padding(MobileMetrics.Spacing.lg)
                }
                .background(Color(uiColor: .systemGroupedBackground))
            }
            .privacySensitive()
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(copied ? L10n("common.copied") : L10n("common.copy"), systemImage: copied ? "checkmark" : "doc.on.doc") {
                        onCopy(value)
                        copied = true
                        Task {
                            try? await Task.sleep(for: .seconds(MobileMetrics.Clipboard.checkmarkConfirmSeconds))
                            copied = false
                        }
                    }
                    .tint(copied ? .green : .accentColor)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n("common.done")) { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }

    private func legendDot(_ text: String, color: Color) -> some View {
        HStack(spacing: MobileMetrics.Spacing.xs) {
            Circle()
                .fill(color)
                .frame(width: MobileMetrics.Control.legendDotSize, height: MobileMetrics.Control.legendDotSize)
            Text(text)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private func color(for ch: Character) -> Color {
        if ch.isNumber { return .blue }
        if ch.isLetter { return .primary }
        return .orange
    }
}
#endif
