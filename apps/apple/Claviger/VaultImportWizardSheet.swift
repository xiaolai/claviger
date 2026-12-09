import AppKit
import ClavigerCore
import SwiftUI
import UniformTypeIdentifiers

struct VaultImportWizardSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var model: VaultModel

    @State private var selectedFormat: VaultImportFormat?
    @State private var selectedFileURL: URL?
    @State private var plan: VaultImportPlan?
    @State private var duplicateStrategy: VaultImportDuplicateStrategy = .skip
    @State private var parseError: String?
    @State private var importing = false
    @State private var importResult: VaultImportResult?
    @State private var showWarnings = false
    @State private var dropTargeted = false

    private enum FormatChoice: Hashable, Identifiable {
        case auto
        case explicit(VaultImportFormat)

        var id: String {
            switch self {
            case .auto: "auto"
            case .explicit(let f): f.rawValue
            }
        }

        var label: String {
            switch self {
            case .auto: "Auto-Detect Format"
            case .explicit(let f): f.displayName
            }
        }
    }

    private var formatChoiceBinding: Binding<FormatChoice> {
        Binding(
            get: { selectedFormat.map(FormatChoice.explicit) ?? .auto },
            set: { next in
                switch next {
                case .auto: selectedFormat = nil
                case .explicit(let f): selectedFormat = f
                }
                if let url = selectedFileURL {
                    loadPreview(from: url)
                }
            }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.none) {
            headerBar
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
                    if let result = importResult {
                        resultSection(result)
                    } else if let plan {
                        previewSection(plan)
                    } else {
                        sourcePickerSection
                    }
                }
                .padding(ClavigerMetrics.Spacing.xl)
            }

            Divider()
            footerBar
        }
        .frame(
            minWidth: ClavigerMetrics.Sheet.importWizardMinWidth,
            idealWidth: ClavigerMetrics.Sheet.importWizardIdealWidth,
            minHeight: ClavigerMetrics.Sheet.importWizardMinHeight,
            idealHeight: ClavigerMetrics.Sheet.importWizardIdealHeight
        )
        .accessibilityIdentifier("VaultImportWizardSheet")
    }

    private var headerBar: some View {
        HStack(spacing: ClavigerMetrics.Spacing.md) {
            Image(systemName: "square.and.arrow.down.on.square")
                .font(.title2)
                .foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                Text("Import Vault Data")
                    .font(.headline)
                Text(headerSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if let plan, importResult == nil {
                Text(plan.format.displayName)
                    .font(ClavigerMetrics.Typography.captionCompactMedium)
                    .padding(.horizontal, ClavigerMetrics.Spacing.sm)
                    .padding(.vertical, ClavigerMetrics.Spacing.xs)
                    .background(Color.accentColor.opacity(ClavigerMetrics.Opacity.badgeTint), in: Capsule())
                    .foregroundStyle(.tint)
            }
        }
        .padding(.horizontal, ClavigerMetrics.Spacing.xl)
        .padding(.vertical, ClavigerMetrics.Spacing.md)
    }

    private var headerSubtitle: String {
        if importResult != nil {
            return "Import completed and encrypted into your vault."
        }
        if let plan {
            return "Dry-run preview for \(plan.fileName) — review before committing."
        }
        return "Supports 1Password (.1pux), Bitwarden JSON/CSV, Chrome/Edge/Brave CSV, and Apple Passwords CSV."
    }

    private var sourcePickerSection: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
            Picker("Source Format", selection: formatChoiceBinding) {
                Text(FormatChoice.auto.label).tag(FormatChoice.auto)
                Divider()
                ForEach(VaultImportFormat.allCases) { format in
                    Text(format.displayName).tag(FormatChoice.explicit(format))
                }
            }
            .pickerStyle(.menu)
            .accessibilityIdentifier("ImportFormatPicker")

            VStack(spacing: ClavigerMetrics.Spacing.md) {
                Image(systemName: "doc.badge.arrow.up")
                    .font(.largeTitle)
                    .foregroundStyle(dropTargeted ? Color.accentColor : Color.secondary)
                Text("Drop an export file here or choose a file")
                    .font(.headline)
                Text("1Password (.1pux) · Bitwarden (.json, .csv) · Chrome/Edge/Brave (.csv) · Apple Passwords (.csv)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button("Choose Export File…", systemImage: "folder") {
                    chooseFile()
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("ImportChooseFileButton")
            }
            .frame(maxWidth: .infinity)
            .padding(ClavigerMetrics.Spacing.xl)
            .background(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.card, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.card, style: .continuous)
                    .strokeBorder(
                        dropTargeted ? Color.accentColor : Color.secondary.opacity(ClavigerMetrics.Opacity.cardBorder),
                        style: StrokeStyle(lineWidth: ClavigerMetrics.Stroke.hairline, dash: [ClavigerMetrics.Spacing.xs])
                    )
            )
            .onDrop(of: [.fileURL], isTargeted: $dropTargeted) { providers in
                handleDrop(providers)
            }

            if let parseError {
                Label(parseError, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
                    .accessibilityIdentifier("ImportParseError")
            }

            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                Label("Local-only zero-knowledge parsing", systemImage: "lock.shield")
                    .font(.callout.weight(.medium))
                Text("Exports are parsed entirely on this Mac (64 MB safety cap), previewed before writing, and encrypted with your vault key before saving to stock Vaultwarden or your local .claviger vault.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func previewSection(_ plan: VaultImportPlan) -> some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                summaryStatCard(title: "Total Items", value: "\(plan.totalCount)", symbol: "tray.full")
                summaryStatCard(title: "Logins", value: "\(plan.loginCount)", symbol: "key")
                summaryStatCard(title: "Folders", value: "\(plan.folders.count)", symbol: "folder")
                summaryStatCard(title: "Duplicates", value: "\(plan.duplicateCount)", symbol: "doc.on.doc")
            }

            let secondaryCounts = secondaryKindSummary(plan)
            if !secondaryCounts.isEmpty {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    ForEach(secondaryCounts, id: \.0) { label, count in
                        Label("\(count) \(label)", systemImage: symbolForLabel(label))
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if plan.duplicateCount > 0 {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    Label(
                        plan.duplicateCount == 1
                            ? "1 matching item already exists in your vault"
                            : "\(plan.duplicateCount) matching items already exist in your vault",
                        systemImage: "doc.on.doc"
                    )
                        .font(.callout)
                    Spacer()
                    Picker("Duplicates", selection: $duplicateStrategy) {
                        ForEach(VaultImportDuplicateStrategy.allCases) { option in
                            Text(option.displayName).tag(option)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .fixedSize()
                    .accessibilityIdentifier("ImportDuplicateStrategyPicker")
                }
                .padding(ClavigerMetrics.Spacing.md)
                .background(
                    RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                )
            }

            if !plan.warnings.isEmpty {
                DisclosureGroup(isExpanded: $showWarnings) {
                    VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                        ForEach(plan.warnings.prefix(20)) { warning in
                            Text(warning.row.map { "Row \($0) · \(warning.itemName): \(warning.message)" } ?? "\(warning.itemName): \(warning.message)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.top, ClavigerMetrics.Spacing.xs)
                } label: {
                    Label(
                        plan.warnings.count == 1
                            ? "1 import warning"
                            : "\(plan.warnings.count) import warnings",
                        systemImage: "exclamationmark.triangle"
                    )
                        .font(.callout.weight(.medium))
                        .foregroundStyle(.orange)
                }
                .padding(ClavigerMetrics.Spacing.md)
                .background(
                    RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                )
            }

            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                HStack {
                    Text("Preview Items")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text("Will import \(plan.itemsToImport(strategy: duplicateStrategy).count) of \(plan.totalCount)")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }

                ScrollView {
                    LazyVStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                        ForEach(plan.items.prefix(200)) { item in
                            previewRow(item, isDuplicate: plan.isDuplicate(item))
                        }
                        if plan.items.count > 200 {
                            Text("Showing first 200 of \(plan.items.count) items.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, ClavigerMetrics.Spacing.xs)
                        }
                    }
                }
                .frame(height: ClavigerMetrics.Sheet.importPreviewListHeight)
                .padding(ClavigerMetrics.Spacing.sm)
                .background(
                    RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                        .fill(Color(nsColor: .textBackgroundColor))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                        .strokeBorder(Color.secondary.opacity(ClavigerMetrics.Opacity.panelBorder), lineWidth: ClavigerMetrics.Stroke.hairline)
                )
            }

            if let parseError {
                Label(parseError, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
            }
        }
    }

    private func summaryStatCard(title: String, value: String, symbol: String) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                HStack(spacing: ClavigerMetrics.Spacing.xs) {
                    Image(systemName: symbol)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(title)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text(value)
                    .font(.title3.weight(.semibold))
                    .monospacedDigit()
            }
            Spacer(minLength: ClavigerMetrics.Spacing.none)
        }
        .padding(ClavigerMetrics.Spacing.md)
        .background(
            RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                .strokeBorder(Color.secondary.opacity(ClavigerMetrics.Opacity.panelBorder), lineWidth: ClavigerMetrics.Stroke.hairline)
        )
    }

    private func previewRow(_ item: ImportedCipher, isDuplicate: Bool) -> some View {
        let skipped = isDuplicate && duplicateStrategy == .skip
        return HStack(spacing: ClavigerMetrics.Spacing.sm) {
            Image(systemName: kindSymbol(item.kind))
                .foregroundStyle(skipped ? .tertiary : .secondary)
                .frame(width: ClavigerMetrics.Icon.sm.box)
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                HStack(spacing: ClavigerMetrics.Spacing.xs) {
                    Text(item.name)
                        .font(ClavigerMetrics.Typography.rowTitleFont)
                        .lineLimit(1)
                        .foregroundStyle(skipped ? .secondary : .primary)
                    if item.totp != nil {
                        Text("TOTP")
                            .font(ClavigerMetrics.Typography.microSemiboldDigit)
                            .padding(.horizontal, ClavigerMetrics.Spacing.xs)
                            .padding(.vertical, ClavigerMetrics.Spacing.xxs)
                            .background(Color.accentColor.opacity(ClavigerMetrics.Opacity.badgeTint), in: Capsule())
                            .foregroundStyle(.tint)
                    }
                    if !item.tags.isEmpty {
                        Text("#\(item.tags[0])")
                            .font(ClavigerMetrics.Typography.microSemiboldDigit)
                            .foregroundStyle(.secondary)
                    }
                }
                Text(item.primarySubtitle)
                    .font(ClavigerMetrics.Typography.rowSubtitleFont)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            if let folder = item.folderName, !folder.isEmpty {
                Label(folder, systemImage: "folder")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            if isDuplicate {
                Text(skipped ? "Skip" : "Duplicate")
                    .font(ClavigerMetrics.Typography.microSemiboldDigit)
                    .padding(.horizontal, ClavigerMetrics.Spacing.xs)
                    .padding(.vertical, ClavigerMetrics.Spacing.xxs)
                    .background(Color.orange.opacity(ClavigerMetrics.Opacity.badgeTint), in: Capsule())
                    .foregroundStyle(.orange)
            }
        }
        .padding(.horizontal, ClavigerMetrics.Spacing.sm)
        .padding(.vertical, ClavigerMetrics.Spacing.xs)
        .opacity(skipped ? ClavigerMetrics.Opacity.half : ClavigerMetrics.Opacity.full)
    }

    private func resultSection(_ result: VaultImportResult) -> some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Image(systemName: "checkmark.circle.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.green)
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                    Text("Import Complete")
                        .font(.title3.weight(.semibold))
                    Text("All imported credentials were encrypted and synced to your vault.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                summaryStatCard(title: "Imported", value: "\(result.importedCount)", symbol: "checkmark.shield")
                summaryStatCard(title: "Folders Created", value: "\(result.createdFolderCount)", symbol: "folder.badge.plus")
                summaryStatCard(title: "Skipped", value: "\(result.skippedDuplicateCount)", symbol: "arrow.uturn.left")
            }
        }
        .accessibilityIdentifier("ImportCompleteSummary")
    }

    private var footerBar: some View {
        HStack(spacing: ClavigerMetrics.Spacing.sm) {
            if plan != nil && importResult == nil {
                Button("Choose Different File…") {
                    chooseFile()
                }
                .disabled(importing)
            }
            Spacer()
            if importResult != nil {
                Button("Done") {
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            } else {
                Button("Cancel", role: .cancel) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(importing)

                if let plan {
                    let count = plan.itemsToImport(strategy: duplicateStrategy).count
                    Button {
                        commitImport(plan)
                    } label: {
                        if importing {
                            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("Importing…")
                            }
                        } else {
                            Text("Import \(count) Item\(count == 1 ? "" : "s")")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(importing || count == 0)
                    .accessibilityIdentifier("ImportCommitButton")
                }
            }
        }
        .padding(.horizontal, ClavigerMetrics.Spacing.xl)
        .padding(.vertical, ClavigerMetrics.Spacing.md)
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.data, .json, .commaSeparatedText, .zip]
        panel.allowsOtherFileTypes = true
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.message = "Select a 1Password (.1pux), Bitwarden (.json/.csv), Chrome/Edge/Brave (.csv), or Apple Passwords (.csv) export."
        if panel.runModal() == .OK, let url = panel.url {
            selectedFileURL = url
            loadPreview(from: url)
        }
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            let resolvedURL: URL?
            if let data = item as? Data {
                resolvedURL = URL(dataRepresentation: data, relativeTo: nil)
            } else if let url = item as? URL {
                resolvedURL = url
            } else {
                resolvedURL = nil
            }
            guard let url = resolvedURL else { return }
            Task { @MainActor in
                selectedFileURL = url
                loadPreview(from: url)
            }
        }
        return true
    }

    private func loadPreview(from url: URL) {
        parseError = nil
        do {
            let built = try model.prepareImportPlan(from: url, format: selectedFormat)
            plan = built
            showWarnings = false
        } catch {
            plan = nil
            parseError = error.localizedDescription
        }
    }

    private func commitImport(_ plan: VaultImportPlan) {
        importing = true
        parseError = nil
        Task {
            do {
                let result = try await model.commitImport(plan, duplicateStrategy: duplicateStrategy)
                importResult = result
                importing = false
            } catch {
                parseError = error.localizedDescription
                importing = false
            }
        }
    }

    private func kindSymbol(_ kind: ItemKind) -> String {
        switch kind {
        case .login: "key"
        case .note: "note.text"
        case .card: "creditcard"
        case .identity: "person.crop.rectangle"
        case .sshKey: "terminal"
        }
    }

    private func secondaryKindSummary(_ plan: VaultImportPlan) -> [(String, Int)] {
        var rows = [(String, Int)]()
        if plan.noteCount > 0 { rows.append((plan.noteCount == 1 ? "Note" : "Notes", plan.noteCount)) }
        if plan.cardCount > 0 { rows.append((plan.cardCount == 1 ? "Card" : "Cards", plan.cardCount)) }
        if plan.identityCount > 0 { rows.append((plan.identityCount == 1 ? "Identity" : "Identities", plan.identityCount)) }
        if plan.sshKeyCount > 0 { rows.append((plan.sshKeyCount == 1 ? "SSH Key" : "SSH Keys", plan.sshKeyCount)) }
        return rows
    }

    private func symbolForLabel(_ label: String) -> String {
        switch label {
        case "Note", "Notes": "note.text"
        case "Card", "Cards": "creditcard"
        case "Identity", "Identities": "person.crop.rectangle"
        case "SSH Key", "SSH Keys": "terminal"
        default: "doc"
        }
    }
}
