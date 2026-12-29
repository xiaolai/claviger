import ClavigerCore
import SwiftUI

/// Safe native SwiftUI Markdown renderer for Secure Notes with a `Preview` / `Raw` toggle.
/// Never executes HTML or scripts; only allows `https://` and `http://` links.
struct MarkdownNoteView: View {
    let text: String
    @State private var showRaw = false

    private enum Block: Identifiable {
        case heading(id: Int, level: Int, content: String)
        case bullet(id: Int, content: String)
        case code(id: Int, content: String)
        case paragraph(id: Int, content: String)

        var id: Int {
            switch self {
            case .heading(let id, _, _), .bullet(let id, _), .code(let id, _), .paragraph(let id, _):
                return id
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
            HStack {
                Text(L10n("item.kind.note"))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
                Picker(L10n("markdown.view_mode"), selection: $showRaw) {
                    Text(L10n("markdown.preview")).tag(false)
                    Text(L10n("markdown.raw")).tag(true)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .fixedSize()
                .accessibilityIdentifier("MarkdownNoteModePicker")
            }

            if showRaw {
                Text(text)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                    ForEach(parseBlocks(text)) { block in
                        blockView(block)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    @ViewBuilder
    private func blockView(_ block: Block) -> some View {
        switch block {
        case .heading(_, let level, let content):
            Text(safeInlineMarkdown(content))
                .font(level == 1 ? .title3.bold() : (level == 2 ? .headline : .subheadline.weight(.semibold)))
                .textSelection(.enabled)
                .padding(.top, ClavigerMetrics.Spacing.xs)
        case .bullet(_, let content):
            HStack(alignment: .top, spacing: ClavigerMetrics.Spacing.xs) {
                Text("•")
                    .foregroundStyle(.secondary)
                Text(safeInlineMarkdown(content))
                    .font(.body)
                    .textSelection(.enabled)
            }
        case .code(_, let content):
            HStack {
                Text(content)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                Spacer(minLength: ClavigerMetrics.Spacing.none)
            }
            .padding(ClavigerMetrics.Spacing.sm)
            .background(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.subtle, style: .continuous)
                    .fill(.quaternary.opacity(ClavigerMetrics.Opacity.half))
            )
        case .paragraph(_, let content):
            Text(safeInlineMarkdown(content))
                .font(.body)
                .textSelection(.enabled)
        }
    }

    private func parseBlocks(_ raw: String) -> [Block] {
        let lines = raw.components(separatedBy: .newlines)
        var blocks = [Block]()
        var inCode = false
        var codeBuffer = [String]()
        var nextID = 0

        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("```") {
                if inCode {
                    blocks.append(.code(id: nextID, content: codeBuffer.joined(separator: "\n")))
                    nextID += 1
                    codeBuffer.removeAll()
                    inCode = false
                } else {
                    inCode = true
                }
                continue
            }
            if inCode {
                codeBuffer.append(line)
                continue
            }
            if trimmed.isEmpty { continue }
            if trimmed.hasPrefix("### ") {
                blocks.append(.heading(id: nextID, level: 3, content: String(trimmed.dropFirst(4))))
            } else if trimmed.hasPrefix("## ") {
                blocks.append(.heading(id: nextID, level: 2, content: String(trimmed.dropFirst(3))))
            } else if trimmed.hasPrefix("# ") {
                blocks.append(.heading(id: nextID, level: 1, content: String(trimmed.dropFirst(2))))
            } else if trimmed.hasPrefix("- ") || trimmed.hasPrefix("* ") {
                blocks.append(.bullet(id: nextID, content: String(trimmed.dropFirst(2))))
            } else {
                blocks.append(.paragraph(id: nextID, content: line))
            }
            nextID += 1
        }
        if inCode, !codeBuffer.isEmpty {
            blocks.append(.code(id: nextID, content: codeBuffer.joined(separator: "\n")))
        }
        return blocks
    }

    private func safeInlineMarkdown(_ input: String) -> AttributedString {
        guard var attributed = try? AttributedString(
            markdown: input,
            options: AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        ) else {
            return AttributedString(input)
        }
        // Strip any non-HTTP(S) links so markdown cannot invoke arbitrary URI schemes.
        for run in attributed.runs {
            if let link = run.link {
                let scheme = link.scheme?.lowercased() ?? ""
                if scheme != "https" && scheme != "http" {
                    attributed[run.range].link = nil
                }
            }
        }
        return attributed
    }
}

/// Inline `#tag` pill editor used in `NewItemSheet` and `EditItemSheet`.
struct TagPillEditor: View {
    @Binding var tags: [String]
    let suggestions: [String]
    @State private var draftTag = ""

    private var availableSuggestions: [String] {
        let existing = Set(tags.map { $0.lowercased() })
        return suggestions.filter { !existing.contains($0.lowercased()) }.prefix(6).map { $0 }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
            if !tags.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        ForEach(tags, id: \.self) { tag in
                            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                                Text("#\(tag)")
                                    .font(ClavigerMetrics.Typography.captionCompactMedium)
                                Button {
                                    tags.removeAll { $0.caseInsensitiveCompare(tag) == .orderedSame }
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .help(L10n("tags.remove_fmt", tag))
                                .accessibilityLabel(L10n("tags.remove_fmt", tag))
                            }
                            .padding(.horizontal, ClavigerMetrics.Spacing.sm)
                            .padding(.vertical, ClavigerMetrics.Spacing.xs)
                            .background(
                                Capsule()
                                    .fill(Color.accentColor.opacity(ClavigerMetrics.Opacity.badgeTint))
                            )
                        }
                    }
                }
            }

            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                TextField(L10n("tags.add_placeholder"), text: $draftTag)
                    .onSubmit { commitDraftTag() }
                    .onChange(of: draftTag) {
                        if draftTag.contains(",") {
                            commitDraftTag()
                        }
                    }
                Button(L10n("common.add")) {
                    commitDraftTag()
                }
                .disabled(VaultTagParser.normalizeTag(draftTag) == nil)
            }

            if !availableSuggestions.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        ForEach(availableSuggestions, id: \.self) { suggestion in
                            Button("#\(suggestion)") {
                                addTag(suggestion)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
            }
        }
    }

    private func commitDraftTag() {
        let parsed = VaultTagParser.parse(draftTag)
        for tag in parsed {
            addTag(tag)
        }
        draftTag = ""
    }

    private func addTag(_ raw: String) {
        guard let normalized = VaultTagParser.normalizeTag(raw) else { return }
        if !tags.contains(where: { $0.caseInsensitiveCompare(normalized) == .orderedSame }) {
            tags.append(normalized)
        }
    }
}
