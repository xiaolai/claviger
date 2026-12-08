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
                        .navigationTitle("Vault Health")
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
                    Section("Summary") {
                        LabeledContent("Passwords checked", value: scan.report.passwordsChecked.formatted())
                            .listRowSeparator(.hidden)
                        if model.vault?.stale == true {
                            Text("Using the last synced vault.")
                                .foregroundStyle(.secondary)
                                .listRowSeparator(.hidden)
                        }
                    }
                    findings("Reused passwords", items: scan.report.reused, generation: scan.generation)
                    findings("Fewer than \(VaultHealthReport.shortPasswordThreshold) characters",
                             items: scan.report.short, generation: scan.generation)
                }
                .listStyle(.inset)
            } else {
                Form {
                    Section {
                        LabeledContent("Passwords checked", value: scan.report.passwordsChecked.formatted())
                        if model.vault?.stale == true {
                            Text("Using the last synced vault.")
                                .foregroundStyle(.secondary)
                        }
                    } footer: {
                        Text("Checks saved passwords in personal logins on this Mac. Items requiring master-password re-prompt are excluded.")
                    }

                    findings("Reused passwords", items: scan.report.reused, generation: scan.generation)
                    findings("Fewer than \(VaultHealthReport.shortPasswordThreshold) characters",
                             items: scan.report.short, generation: scan.generation)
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
            ProgressView("Checking passwords…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func findings(_ title: String, items: [ItemSummary], generation: Int) -> some View {
        Section(title) {
            if items.isEmpty {
                Label("None found", systemImage: "checkmark.circle")
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
            } else {
                ForEach(items) { item in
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
                                Text(item.subtitle ?? item.host ?? item.kind.label)
                                    .font(ClavigerMetrics.Typography.rowSubtitleFont)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer(minLength: ClavigerMetrics.Spacing.sm)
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
        }
    }
}
