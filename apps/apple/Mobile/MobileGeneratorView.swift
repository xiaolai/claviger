#if os(iOS)
import Observation
import SwiftUI

@Observable @MainActor
final class MobileGeneratorHistory {
    struct Entry: Identifiable, Equatable {
        let id = UUID()
        let value: String
        let mode: String
        let createdAt: Date
    }

    static let shared = MobileGeneratorHistory()
    static let maxEntries = 10

    private(set) var entries: [Entry] = []

    private init() {}

    func record(_ value: String, mode: String) {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if entries.first?.value == trimmed { return }
        entries.removeAll { $0.value == trimmed }
        entries.insert(Entry(value: trimmed, mode: mode, createdAt: Date()), at: 0)
        if entries.count > Self.maxEntries {
            entries.removeSubrange(Self.maxEntries...)
        }
    }

    func clear() {
        entries.removeAll()
    }
}

struct MobileGeneratorView: View {
    enum Mode: String, CaseIterable, Identifiable {
        case random = "Random"
        case memorable = "Memorable"
        case pin = "PIN"

        var id: Self { self }

        var localizedTitle: String {
            switch self {
            case .random: L10n("generator.mode.random")
            case .memorable: L10n("generator.mode.memorable")
            case .pin: L10n("generator.mode.pin")
            }
        }

        static func fromStored(_ raw: String) -> Mode {
            switch raw {
            case "Random", "Password": return .random
            case "Memorable", "Passphrase": return .memorable
            case "PIN": return .pin
            default: return .random
            }
        }
    }

    let onCopy: (String) -> Void
    var onUse: ((String) -> Void)? = nil
    var startEmpty: Bool = false

    @Environment(\.dismiss) private var dismiss
    @AppStorage("pref.gen.mode") private var modeRaw = Mode.random.rawValue
    @AppStorage("pref.gen.length") private var length = 20
    @AppStorage("pref.gen.extendedLength") private var extendedLength = false
    @AppStorage("pref.gen.upper") private var uppercase = true
    @AppStorage("pref.gen.lower") private var lowercase = true
    @AppStorage("pref.gen.digits") private var digits = true
    @AppStorage("pref.gen.symbols") private var symbols = true
    @AppStorage("pref.gen.ambiguous") private var avoidAmbiguous = false
    @AppStorage("pref.gen.words") private var wordCount = 6
    @AppStorage("pref.gen.separator") private var separator = "-"
    @AppStorage("pref.gen.capitalize") private var capitalize = false
    @AppStorage("pref.gen.pinLength") private var pinLength = 6

    @State private var generated = ""
    @State private var copied = false
    @State private var copiedHistoryID: UUID?
    @State private var historyExpanded = false
    @State private var errorMessage: String?

    private let history = MobileGeneratorHistory.shared

    private var mode: Binding<Mode> {
        Binding(
            get: { Mode.fromStored(modeRaw) },
            set: { modeRaw = $0.rawValue }
        )
    }

    private var maxPasswordLength: Int {
        extendedLength ? 128 : 64
    }

    private var hasAnyCharacterSet: Bool {
        uppercase || lowercase || digits || symbols
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: MobileMetrics.Spacing.md) {
                        HStack(alignment: .top, spacing: MobileMetrics.Spacing.sm) {
                            Group {
                                if generated.isEmpty {
                                    Text(startEmpty ? L10n("generator.regenerate") : L10n("generator.generating"))
                                        .font(.title3.monospaced())
                                        .foregroundStyle(.secondary)
                                } else {
                                    ColorCodedSecretText(
                                        value: generated,
                                        font: .system(size: MobileMetrics.Typography.generatorOutputSize, weight: .semibold, design: .monospaced)
                                    )
                                    .clavigerLTRData()
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                            .onTapGesture { copyGenerated() }

                            HStack(spacing: MobileMetrics.Spacing.none) {
                                MobileIconActionButton(label: L10n("generator.regenerate"), systemImage: "arrow.clockwise") {
                                    regenerate(recordPrevious: true)
                                }
                                MobileIconActionButton(
                                    label: L10n("generator.copy_password"),
                                    systemImage: "doc.on.doc",
                                    confirmed: copied
                                ) {
                                    copyGenerated()
                                }
                                .disabled(generated.isEmpty)
                            }
                        }

                        if !generated.isEmpty {
                            MobilePasswordStrengthBar(password: generated)
                        }

                        if let errorMessage {
                            Text(errorMessage)
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                    }
                    .padding(.vertical, MobileMetrics.Spacing.xs)
                }

                Section {
                    Picker(L10n("common.type"), selection: mode) {
                        ForEach(Mode.allCases) { option in
                            Text(option.localizedTitle).tag(option)
                        }
                    }
                    .pickerStyle(.menu)
                    .accessibilityIdentifier("GeneratorModePicker")
                }

                switch mode.wrappedValue {
                case .random:
                    Section(L10n("generator.length")) {
                        VStack(spacing: MobileMetrics.Spacing.sm) {
                            Stepper(L10n("generator.length_fmt", length), value: $length, in: 8...maxPasswordLength)
                                .monospacedDigit()
                            Slider(
                                value: Binding(
                                    get: { Double(min(max(length, 8), maxPasswordLength)) },
                                    set: { length = Int($0.rounded()) }
                                ),
                                in: 8...Double(maxPasswordLength),
                                step: 1
                            )
                            .accessibilityLabel(L10n("generator.password_length"))
                        }
                        Toggle(L10n("generator.extended_length"), isOn: $extendedLength)
                    }

                    Section(L10n("generator.characters")) {
                        Toggle(L10n("generator.uppercase_az"), isOn: $uppercase)
                            .disabled(uppercase && !lowercase && !digits && !symbols)
                        Toggle(L10n("generator.lowercase_az"), isOn: $lowercase)
                            .disabled(lowercase && !uppercase && !digits && !symbols)
                        Toggle(L10n("generator.digits_09"), isOn: $digits)
                            .disabled(digits && !uppercase && !lowercase && !symbols)
                        Toggle(L10n("generator.symbols_ex"), isOn: $symbols)
                            .disabled(symbols && !uppercase && !lowercase && !digits)
                        Toggle(L10n("generator.avoid_ambiguous"), isOn: $avoidAmbiguous)
                    }

                case .memorable:
                    Section(L10n("generator.passphrase_options")) {
                        Stepper(L10n("generator.words_fmt", wordCount), value: $wordCount, in: PassphraseOptions.wordCounts)
                            .monospacedDigit()
                        Picker(L10n("generator.separator"), selection: $separator) {
                            Text(L10n("generator.sep.hyphen")).tag("-")
                            Text(L10n("generator.sep.period")).tag(".")
                            Text(L10n("generator.sep.space")).tag(" ")
                            Text(L10n("generator.sep.underscore")).tag("_")
                        }
                        Toggle(L10n("generator.capitalize_words"), isOn: $capitalize)
                    }

                case .pin:
                    Section(L10n("generator.pin_options")) {
                        VStack(spacing: MobileMetrics.Spacing.sm) {
                            Stepper(L10n("generator.digits_count_fmt", pinLength), value: $pinLength, in: 4...12)
                                .monospacedDigit()
                            Slider(
                                value: Binding(
                                    get: { Double(min(max(pinLength, 4), 12)) },
                                    set: { pinLength = Int($0.rounded()) }
                                ),
                                in: 4...12,
                                step: 1
                            )
                            .accessibilityLabel(L10n("generator.pin_digits"))
                        }
                    }
                }

                if !history.entries.isEmpty {
                    Section {
                        DisclosureGroup(L10n("generator.recent_history_fmt", history.entries.count), isExpanded: $historyExpanded) {
                            ForEach(history.entries) { entry in
                                HStack(spacing: MobileMetrics.Spacing.sm) {
                                    VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                                        ColorCodedSecretText(
                                            value: entry.value,
                                            font: .footnote.monospaced()
                                        )
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        Text("\(Mode.fromStored(entry.mode).localizedTitle) · \(ClavigerL10n.formatDate(entry.createdAt, dateStyle: .none, timeStyle: .short))")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .contentShape(Rectangle())
                                    .onTapGesture { copyHistoryEntry(entry) }

                                    MobileIconActionButton(
                                        label: L10n("generator.copy_recent"),
                                        systemImage: "doc.on.doc",
                                        confirmed: copiedHistoryID == entry.id
                                    ) {
                                        copyHistoryEntry(entry)
                                    }
                                }
                            }
                            Button(L10n("generator.clear_history"), role: .destructive) {
                                history.clear()
                                historyExpanded = false
                            }
                        }
                    } footer: {
                        Text(L10n("generator.history_footer"))
                    }
                }

                if let onUse {
                    Section {
                        Button {
                            history.record(generated, mode: mode.wrappedValue.rawValue)
                            onUse(generated)
                            dismiss()
                        } label: {
                            Text(L10n("generator.use_password"))
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .disabled(generated.isEmpty)
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                    }
                }
            }
            .privacySensitive()
            .navigationTitle(L10n("nav.generator"))
            .navigationBarTitleDisplayMode(onUse == nil ? .large : .inline)
            .toolbar {
                if onUse != nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n("common.cancel"), role: .cancel) { dismiss() }
                    }
                }
            }
            .onAppear {
                if length > maxPasswordLength { length = maxPasswordLength }
                if length < 8 { length = 8 }
                if startEmpty {
                    generated = ""
                    return
                }
                if generated.isEmpty { regenerate() }
            }
            .onChange(of: extendedLength) {
                if !extendedLength && length > 64 {
                    length = 64
                }
            }
            .onChange(of: modeRaw) { regenerate() }
            .onChange(of: length) { regenerate() }
            .onChange(of: uppercase) { regenerate() }
            .onChange(of: lowercase) { regenerate() }
            .onChange(of: digits) { regenerate() }
            .onChange(of: symbols) { regenerate() }
            .onChange(of: avoidAmbiguous) { regenerate() }
            .onChange(of: wordCount) { regenerate() }
            .onChange(of: separator) { regenerate() }
            .onChange(of: capitalize) { regenerate() }
            .onChange(of: pinLength) { regenerate() }
        }
    }

    private func regenerate(recordPrevious: Bool = false) {
        if recordPrevious && !generated.isEmpty {
            history.record(generated, mode: mode.wrappedValue.rawValue)
        }
        errorMessage = nil
        do {
            switch mode.wrappedValue {
            case .random:
                var opts = PasswordOptions(length: max(8, min(maxPasswordLength, length)))
                opts.uppercase = uppercase
                opts.lowercase = lowercase
                opts.digits = digits
                opts.symbols = symbols
                opts.avoidAmbiguous = avoidAmbiguous
                if !hasAnyCharacterSet {
                    opts.lowercase = true
                }
                generated = try opts.generate()
            case .memorable:
                let opts = PassphraseOptions(
                    words: max(PassphraseOptions.wordCounts.lowerBound, min(PassphraseOptions.wordCounts.upperBound, wordCount)),
                    separator: separator,
                    capitalize: capitalize
                )
                generated = try opts.generate()
            case .pin:
                let count = max(4, min(12, pinLength))
                var rng = SystemRandomNumberGenerator()
                let digitsPool = Array("0123456789")
                generated = String((0..<count).compactMap { _ in digitsPool.randomElement(using: &rng) })
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func copyGenerated() {
        guard !generated.isEmpty else { return }
        history.record(generated, mode: mode.wrappedValue.rawValue)
        onCopy(generated)
        copied = true
        Task {
            try? await Task.sleep(for: .seconds(MobileMetrics.Clipboard.checkmarkConfirmSeconds))
            copied = false
        }
    }

    private func copyHistoryEntry(_ entry: MobileGeneratorHistory.Entry) {
        onCopy(entry.value)
        copiedHistoryID = entry.id
        Task {
            try? await Task.sleep(for: .seconds(MobileMetrics.Clipboard.checkmarkConfirmSeconds))
            if copiedHistoryID == entry.id { copiedHistoryID = nil }
        }
    }
}
#endif
