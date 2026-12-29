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
            case .auto: L10n("import.format.auto")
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
                .background(Color(nsColor: .controlBackgroundColor))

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

            footerBar
                .background(Color(nsColor: .controlBackgroundColor))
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
                Text(L10n("import.title"))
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
            return L10n("import.subtitle.complete")
        }
        if let plan {
            return L10n("import.subtitle.preview_fmt", plan.fileName)
        }
        return L10n("import.subtitle.supported")
    }

    private var sourcePickerSection: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
            Picker(L10n("import.format.source"), selection: formatChoiceBinding) {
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
                Text(L10n("import.drop.title"))
                    .font(.headline)
                Text("1Password (.1pux, .1pif) · Bitwarden (.json, .csv) · Chrome/Edge/Brave (.csv) · Apple Passwords (.csv)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button(L10n("import.drop.choose"), systemImage: "folder") {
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
                Label(L10n("import.privacy.title"), systemImage: "lock.shield")
                    .font(.callout.weight(.medium))
                Text(L10n("import.privacy.body"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func previewSection(_ plan: VaultImportPlan) -> some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.lg) {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                summaryStatCard(title: L10n("import.stat.total"), value: "\(plan.totalCount)", symbol: "tray.full")
                summaryStatCard(title: L10n("nav.logins"), value: "\(plan.loginCount)", symbol: "key")
                summaryStatCard(title: L10n("nav.folders"), value: "\(plan.folders.count)", symbol: "folder")
                summaryStatCard(title: L10n("import.stat.duplicates"), value: "\(plan.duplicateCount)", symbol: "doc.on.doc")
            }

            let secondaryCounts = secondaryKindSummary(plan)
            if !secondaryCounts.isEmpty {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    ForEach(secondaryCounts, id: \.kind) { entry in
                        Label(entry.label, systemImage: kindSymbol(entry.kind))
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if plan.duplicateCount > 0 {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    Label(
                        L10nPlural("import.matching_items.count", count: plan.duplicateCount),
                        systemImage: "doc.on.doc"
                    )
                        .font(.callout)
                    Spacer()
                    Picker(L10n("import.stat.duplicates"), selection: $duplicateStrategy) {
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
                            Text(warning.row.map { L10n("import.warning_row_fmt", $0, warning.itemName, warning.message) } ?? "\(warning.itemName): \(warning.message)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.top, ClavigerMetrics.Spacing.xs)
                } label: {
                    Label(
                        L10nPlural("import.warnings.count", count: plan.warnings.count),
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
                    Text(L10n("import.preview_items"))
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Text(L10n("import.will_import_fmt", plan.itemsToImport(strategy: duplicateStrategy).count, plan.totalCount))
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
                            Text(L10n("import.showing_first_200_fmt", plan.items.count))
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
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                    Label(parseError, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.red)
                    if model.isLocalVault && model.vault?.stale == true {
                        Button(L10n("auth.local.choose_file"), systemImage: "folder") {
                            model.pickAndReconnectLocalVault { reconnected in
                                if reconnected {
                                    self.parseError = nil
                                }
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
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
                Text(skipped ? L10n("common.skip") : L10n("common.duplicate"))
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
                    Text(L10n("import.complete.title"))
                        .font(.title3.weight(.semibold))
                    Text(L10n("import.complete.subtitle"))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                summaryStatCard(title: L10n("import.stat.imported"), value: "\(result.importedCount)", symbol: "checkmark.shield")
                summaryStatCard(title: L10n("import.stat.folders_created"), value: "\(result.createdFolderCount)", symbol: "folder.badge.plus")
                summaryStatCard(title: L10n("import.stat.skipped"), value: "\(result.skippedDuplicateCount)", symbol: "arrow.uturn.left")
            }
        }
        .accessibilityIdentifier("ImportCompleteSummary")
    }

    private var footerBar: some View {
        HStack(spacing: ClavigerMetrics.Spacing.sm) {
            if plan != nil && importResult == nil {
                Button(L10n("import.choose_different")) {
                    chooseFile()
                }
                .disabled(importing)
            }
            Spacer()
            if importResult != nil {
                Button(L10n("common.done")) {
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            } else {
                Button(L10n("common.cancel"), role: .cancel) {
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
                                Text(L10n("import.importing"))
                            }
                        } else {
                            Text(L10nPlural("import.commit.count", count: count))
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
        var types: [UTType] = [.data, .json, .commaSeparatedText, .zip, .folder]
        if let onePux = UTType(filenameExtension: "1pux") { types.append(onePux) }
        if let onePif = UTType(filenameExtension: "1pif") { types.append(onePif) }
        panel.allowedContentTypes = types
        panel.allowsOtherFileTypes = true
        panel.allowsMultipleSelection = false
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.treatsFilePackagesAsDirectories = false
        panel.message = L10n("import.drop.panel_message")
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

    private struct SecondaryKindCount {
        let kind: ItemKind
        let label: String
    }

    private func secondaryKindSummary(_ plan: VaultImportPlan) -> [SecondaryKindCount] {
        var rows = [SecondaryKindCount]()
        if plan.noteCount > 0 { rows.append(.init(kind: .note, label: L10nPlural("item.kind.note.count", count: plan.noteCount))) }
        if plan.cardCount > 0 { rows.append(.init(kind: .card, label: L10nPlural("item.kind.card.count", count: plan.cardCount))) }
        if plan.identityCount > 0 { rows.append(.init(kind: .identity, label: L10nPlural("item.kind.identity.count", count: plan.identityCount))) }
        if plan.sshKeyCount > 0 { rows.append(.init(kind: .sshKey, label: L10nPlural("item.kind.ssh_key.count", count: plan.sshKeyCount))) }
        return rows
    }
}
