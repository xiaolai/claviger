import ClavigerCore
import SwiftUI

struct VaultHealthView: View {
    let model: VaultModel
    var embedded = false
    var onSelectItem: ((UUID) -> Void)?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Group {
            if embedded {
                healthContent
            } else {
                NavigationStack {
                    healthContent
                        .navigationTitle("Watchtower")
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Done") { dismiss() }
                            }
                        }
                }
                .frame(
                    minWidth: ClavigerMetrics.Sheet.healthMinWidth,
                    idealWidth: ClavigerMetrics.Sheet.healthIdealWidth,
                    minHeight: ClavigerMetrics.Sheet.healthMinHeight,
                    idealHeight: ClavigerMetrics.Sheet.healthIdealHeight
                )
            }
        }
        .onAppear {
            model.ensureHealthReport()
        }
        .onChange(of: model.vaultGeneration) {
            model.ensureHealthReport()
        }
    }

    @ViewBuilder
    private var healthContent: some View {
        if model.phase == .open, let scan = model.cachedHealthReport, scan.generation == model.vaultGeneration {
            if embedded {
                List {
                    watchtowerSummarySection(scan.report)
                    hibpSection(generation: scan.generation)
                    findings("Reused Passwords", items: scan.report.reused, badge: "Reused", badgeColor: .red, generation: scan.generation)
                    findings("Weak Passwords", items: scan.report.weak, badge: "Weak", badgeColor: .orange, generation: scan.generation)
                    findings("Short Passwords (< \(VaultHealthReport.shortPasswordThreshold) chars)",
                             items: scan.report.short, badge: "Short", badgeColor: .orange, generation: scan.generation)
                    httpFindingsSection(scan.report.insecureHTTP, generation: scan.generation)
                    cardFindingsSection(scan.report.expiringCards, generation: scan.generation)
                    twoFactorSection(scan.report.twoFactorEligible, generation: scan.generation)
                }
                .listStyle(.inset)
            } else {
                Form {
                    watchtowerSummarySection(scan.report)
                    hibpSection(generation: scan.generation)
                    findings("Reused Passwords", items: scan.report.reused, badge: "Reused", badgeColor: .red, generation: scan.generation)
                    findings("Weak Passwords", items: scan.report.weak, badge: "Weak", badgeColor: .orange, generation: scan.generation)
                    findings("Short Passwords (< \(VaultHealthReport.shortPasswordThreshold) chars)",
                             items: scan.report.short, badge: "Short", badgeColor: .orange, generation: scan.generation)
                    httpFindingsSection(scan.report.insecureHTTP, generation: scan.generation)
                    cardFindingsSection(scan.report.expiringCards, generation: scan.generation)
                    twoFactorSection(scan.report.twoFactorEligible, generation: scan.generation)
                }
                .formStyle(.grouped)
            }
        } else if model.healthReportFailed, model.phase == .open {
            ContentUnavailableView {
                Label("Couldn’t Check Vault", systemImage: "exclamationmark.shield")
            } description: {
                Text("Try syncing your vault and checking again.")
            } actions: {
                Button("Try Again") {
                    model.ensureHealthReport(force: true)
                }
            }
        } else {
            ProgressView("Running Watchtower audit…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func scoreColor(for score: Int) -> Color {
        if score >= 85 { return .green }
        if score >= 60 { return .orange }
        return .red
    }

    private func watchtowerSummarySection(_ report: VaultHealthReport) -> some View {
        Section("Watchtower Overview") {
            HStack(spacing: ClavigerMetrics.Spacing.lg) {
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Text("Security Score")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    HStack(alignment: .firstTextBaseline, spacing: ClavigerMetrics.Spacing.xs) {
                        Text("\(report.score)")
                            .font(.largeTitle.bold())
                            .monospacedDigit()
                            .foregroundStyle(scoreColor(for: report.score))
                        Text("/ 100")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: ClavigerMetrics.Spacing.md)
                VStack(alignment: .trailing, spacing: ClavigerMetrics.Spacing.xs) {
                    Label("\(report.passwordsChecked) passwords checked", systemImage: "key")
                        .font(.callout)
                        .monospacedDigit()
                    Label("\(report.totalFindingsCount) total finding\(report.totalFindingsCount == 1 ? "" : "s")",
                          systemImage: report.totalFindingsCount == 0 ? "checkmark.shield" : "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(report.totalFindingsCount == 0 ? Color.green : Color.orange)
                        .monospacedDigit()
                }
            }
            .padding(.vertical, ClavigerMetrics.Spacing.xs)
            .listRowSeparator(.hidden)
            .accessibilityIdentifier("WatchtowerScoreHeader")

            if model.vault?.stale == true {
                Text("Using the last synced vault snapshot.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
            }
        }
    }

    @ViewBuilder
    private func hibpSection(generation: Int) -> some View {
        Section("Breach Check (HIBP k-Anonymity)") {
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    Button {
                        model.checkWatchtowerBreaches()
                    } label: {
                        Label(
                            model.checkingBreaches ? "Checking Breaches…" : "Check Breaches (HIBP)",
                            systemImage: "shield.lefthalf.filled.badge.checkmark"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.checkingBreaches)
                    .accessibilityIdentifier("WatchtowerCheckHIBPButton")

                    if model.checkingBreaches {
                        ProgressView()
                            .controlSize(.small)
                    }
                    Spacer()
                }
                Text("Opt-in privacy check: sends only the first 5 characters of each password's SHA-1 hash to Have I Been Pwned. Full hashes, passwords, and domains never leave this Mac.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let error = model.breachCheckError {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
            .padding(.vertical, ClavigerMetrics.Spacing.xs)
            .listRowSeparator(.hidden)

            if let breaches = model.breachFindings {
                if breaches.isEmpty {
                    Label("No compromised passwords found in Have I Been Pwned.", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .listRowSeparator(.hidden)
                } else {
                    ForEach(breaches) { entry in
                        findingRow(
                            item: entry.item,
                            detailText: "Seen in \(entry.breachCount.formatted()) breach\(entry.breachCount == 1 ? "" : "es")",
                            badge: "Exposed",
                            badgeColor: .red,
                            generation: generation
                        )
                    }
                }
            }
        }
    }

    private struct ScopedFindingRow: Identifiable {
        let id: String
        let item: ItemSummary
    }

    private func findings(_ title: String, items: [ItemSummary], badge: String, badgeColor: Color, generation: Int) -> some View {
        let scoped = items.map { ScopedFindingRow(id: "\(badge)-\($0.id.uuidString)", item: $0) }
        return Section("\(title) (\(items.count))") {
            if scoped.isEmpty {
                Label("None found", systemImage: "checkmark.circle")
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
            } else {
                ForEach(scoped) { entry in
                    findingRow(
                        item: entry.item,
                        detailText: entry.item.subtitle ?? entry.item.host ?? entry.item.kind.label,
                        badge: badge,
                        badgeColor: badgeColor,
                        generation: generation
                    )
                }
            }
        }
    }

    private func httpFindingsSection(_ items: [WatchtowerHTTPFinding], generation: Int) -> some View {
        Section("Unencrypted HTTP Websites (\(items.count))") {
            if items.isEmpty {
                Label("None found", systemImage: "checkmark.circle")
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
            } else {
                ForEach(items, id: \.id) { entry in
                    findingRow(
                        item: entry.item,
                        detailText: entry.uri,
                        badge: "HTTP",
                        badgeColor: .orange,
                        generation: generation
                    )
                    .id("http-\(entry.id.uuidString)")
                }
            }
        }
    }

    private func cardFindingsSection(_ items: [WatchtowerCardFinding], generation: Int) -> some View {
        Section("Expiring & Expired Cards (\(items.count))") {
            if items.isEmpty {
                Label("None found", systemImage: "checkmark.circle")
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
            } else {
                ForEach(items, id: \.id) { entry in
                    findingRow(
                        item: entry.item,
                        detailText: "Expires \(entry.expiryLabel)",
                        badge: entry.expired ? "Expired" : "Expiring",
                        badgeColor: entry.expired ? .red : .orange,
                        generation: generation
                    )
                    .id("card-\(entry.id.uuidString)")
                }
            }
        }
    }

    private func twoFactorSection(_ items: [WatchtowerTwoFactorFinding], generation: Int) -> some View {
        Section("2FA Available (\(items.count))") {
            if items.isEmpty {
                Label("All 2FA-eligible logins are protected.", systemImage: "checkmark.circle")
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
            } else {
                ForEach(items, id: \.id) { entry in
                    findingRow(
                        item: entry.item,
                        detailText: "Supports 2FA on \(entry.domain)",
                        badge: "Add 2FA",
                        badgeColor: .blue,
                        generation: generation
                    )
                    .id("2fa-\(entry.id.uuidString)")
                }
            }
        }
    }

    private func findingRow(
        item: ItemSummary,
        detailText: String,
        badge: String,
        badgeColor: Color,
        generation: Int
    ) -> some View {
        Button {
            guard model.phase == .open, model.vaultGeneration == generation else { return }
            if let onSelectItem {
                onSelectItem(item.id)
            } else {
                model.select(item.id)
                dismiss()
            }
        } label: {
            HStack(spacing: ClavigerMetrics.Spacing.md) {
                ItemBadgeView(
                    name: item.name,
                    host: item.host,
                    kind: item.kind,
                    size: ClavigerMetrics.Badge.row
                )
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Text(item.name)
                        .font(ClavigerMetrics.Typography.rowTitleFont)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(detailText)
                        .font(ClavigerMetrics.Typography.rowSubtitleFont)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: ClavigerMetrics.Spacing.sm)
                Text(badge)
                    .font(ClavigerMetrics.Typography.microSemiboldDigit)
                    .foregroundStyle(badgeColor)
                    .padding(.horizontal, ClavigerMetrics.Spacing.sm)
                    .padding(.vertical, ClavigerMetrics.Spacing.xxs)
                    .background(
                        Capsule()
                            .fill(badgeColor.opacity(ClavigerMetrics.Opacity.badgeTint))
                    )
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            .padding(.vertical, ClavigerMetrics.Row.itemPaddingV)
            .frame(minHeight: ClavigerMetrics.Row.itemMinHeight)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowSeparator(.hidden)
        .listRowInsets(ClavigerMetrics.Row.listInsets)
    }
}
