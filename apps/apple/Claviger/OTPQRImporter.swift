import AppKit
import ClavigerCore
import SwiftUI
import UniformTypeIdentifiers

struct PasswordStrengthMeter: View {
    let password: String

    private var strength: PasswordStrength {
        PasswordStrength.evaluate(password)
    }

    private var color: Color {
        switch strength.level {
        case .veryWeak: .red
        case .weak: .orange
        case .fair: .yellow
        case .strong: .green
        case .excellent: .mint
        }
    }

    var body: some View {
        if !password.isEmpty {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                GeometryReader { proxy in
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(.quaternary)
                        Capsule()
                            .fill(color)
                            .frame(width: max(ClavigerMetrics.Spacing.sm, proxy.size.width * strength.fraction))
                    }
                }
                .frame(height: ClavigerMetrics.Spacing.xs)
                Text(strength.label)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(color)
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel(L10n("strength.a11y_fmt", strength.label))
        }
    }
}

struct InlineGeneratorPopover: View {
    @Binding var password: String
    @Binding var showPassword: Bool
    @State private var options = PasswordOptions()
    @State private var preview = ""

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.md) {
            Text(L10n("editor.generate_password")).font(.headline)
            Text(preview)
                .font(.body.monospaced())
                .textSelection(.enabled)
                .clavigerLTRData()
                .padding(ClavigerMetrics.Spacing.sm)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous))
                .frame(maxWidth: .infinity, alignment: .leading)
            Stepper(L10n("generator.length_fmt", options.length), value: $options.length, in: 8...64)
            Toggle(L10n("generator.uppercase"), isOn: $options.uppercase)
            Toggle(L10n("generator.lowercase"), isOn: $options.lowercase)
            Toggle(L10n("generator.digits"), isOn: $options.digits)
            Toggle(L10n("generator.symbols"), isOn: $options.symbols)
            Toggle(L10n("generator.avoid_ambiguous"), isOn: $options.avoidAmbiguous)
            HStack {
                ClavigerIconButton(
                    title: L10n("generator.regenerate_password"),
                    systemName: "arrow.clockwise",
                    helpText: L10n("generator.regenerate_password"),
                    action: regenerate
                )
                Spacer()
                Button(L10n("generator.use_password")) {
                    password = preview
                    showPassword = true
                }
                .buttonStyle(.borderedProminent)
                .disabled(preview.isEmpty)
            }
        }
        .padding(ClavigerMetrics.Spacing.lg)
        .frame(width: ClavigerMetrics.Popover.generatorWidth)
        .onAppear(perform: regenerate)
        .onChange(of: options.length, regenerate)
        .onChange(of: options.uppercase, regenerate)
        .onChange(of: options.lowercase, regenerate)
        .onChange(of: options.digits, regenerate)
        .onChange(of: options.symbols, regenerate)
        .onChange(of: options.avoidAmbiguous, regenerate)
    }

    private func regenerate() {
        preview = (try? options.generate()) ?? ""
    }
}

struct OTPFieldEditor: View {
    @Binding var totp: String
    @State private var scanError: String?
    @State private var scanning = false

    var body: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.sm) {
            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                TextField(L10n("otp.field.label"), text: $totp, prompt: Text(L10n("otp.field.prompt")))
                    .font(.body.monospaced())
                    .clavigerLTRData()
                ClavigerIconButton(
                    title: L10n("otp.scan_screen"),
                    systemName: "qrcode.viewfinder",
                    helpText: L10n("otp.scan_screen"),
                    action: scanFromScreen
                )
                .disabled(scanning)

                ClavigerIconButton(
                    title: L10n("otp.paste_clipboard"),
                    systemName: "doc.on.clipboard",
                    helpText: L10n("otp.paste_clipboard_help"),
                    action: pasteFromClipboard
                )

                ClavigerIconButton(
                    title: L10n("otp.import_image"),
                    systemName: "photo",
                    helpText: L10n("otp.import_image"),
                    action: importFromFile
                )
            }

            if let error = scanError {
                Label(error, systemImage: "exclamationmark.circle")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            if OTPAuthPayload.parse(totp) != nil {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    if let code = OTPAuthPayload.previewCode(for: totp, at: context.date) {
                        let period = max(Int(code.period), 1)
                        let remaining = period - (Int(context.date.timeIntervalSince1970) % period)
                        HStack(spacing: ClavigerMetrics.Spacing.sm) {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                                .font(.caption)
                            Text(code.code)
                                .font(.callout.weight(.medium).monospacedDigit())
                            Text("(\(remaining)s)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel(L10n("otp.preview_a11y_fmt", code.code, remaining))
                    }
                }
            }
        }
    }

    private nonisolated static func secureRemoveTemporaryFile(at url: URL, privateDir: URL) {
        if let handle = try? FileHandle(forWritingTo: url) {
            let fileSize = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int) ?? 0
            if fileSize > 0 {
                let zeros = Data(count: min(fileSize, 65_536))
                var remaining = fileSize
                try? handle.seek(toOffset: 0)
                while remaining > 0 {
                    let chunk = remaining >= zeros.count ? zeros : Data(count: remaining)
                    try? handle.write(contentsOf: chunk)
                    remaining -= chunk.count
                }
                try? handle.synchronize()
            }
            try? handle.close()
        }
        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.removeItem(at: privateDir)
    }

    private func scanFromScreen() {
        scanError = nil
        scanning = true
        let fm = FileManager.default
        let privateDir = fm.temporaryDirectory
            .appendingPathComponent("claviger-qr-\(UUID().uuidString)", isDirectory: true)
        let tmpURL = privateDir.appendingPathComponent("capture.png")
        Task.detached(priority: .userInitiated) {
            defer { Self.secureRemoveTemporaryFile(at: tmpURL, privateDir: privateDir) }
            do {
                try fm.createDirectory(
                    at: privateDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
                fm.createFile(
                    atPath: tmpURL.path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                )
            } catch {
                await MainActor.run {
                    scanning = false
                    scanError = L10n("otp.error.private_dir")
                }
                return
            }
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
            process.arguments = ["-i", "-x", tmpURL.path]
            do {
                try process.run()
                process.waitUntilExit()
            } catch {
                await MainActor.run {
                    scanning = false
                    scanError = L10n("otp.error.screencapture")
                }
                return
            }
            guard FileManager.default.fileExists(atPath: tmpURL.path),
                  let image = NSImage(contentsOf: tmpURL),
                  let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
                await MainActor.run { scanning = false }
                return
            }
            let payload = OTPAuthPayload.extractQRPayload(from: cgImage)
            await MainActor.run {
                scanning = false
                if let payload {
                    totp = payload.rawValue
                    scanError = nil
                } else {
                    scanError = L10n("otp.error.no_qr_selection")
                }
            }
        }
    }

    private func pasteFromClipboard() {
        scanError = nil
        let pb = NSPasteboard.general
        if let image = NSImage(pasteboard: pb),
           let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil),
           let payload = OTPAuthPayload.extractQRPayload(from: cgImage) {
            totp = payload.rawValue
            return
        }
        if let text = pb.string(forType: .string), let payload = OTPAuthPayload.parse(text) {
            totp = payload.rawValue
            return
        }
        scanError = L10n("otp.error.no_qr_clipboard")
    }

    private func importFromFile() {
        scanError = nil
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let image = NSImage(contentsOf: url),
              let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil),
              let payload = OTPAuthPayload.extractQRPayload(from: cgImage) else {
            scanError = L10n("otp.error.no_qr_image")
            return
        }
        totp = payload.rawValue
    }
}

struct URIMatchPicker: View {
    @Binding var match: Int?

    var body: some View {
        Picker(L10n("uri.match.label"), selection: $match) {
            Text(L10n("uri.match.default")).tag(nil as Int?)
            Text(L10n("uri.match.base_domain")).tag(Optional(0))
            Text(L10n("uri.match.host")).tag(Optional(1))
            Text(L10n("uri.match.starts_with")).tag(Optional(2))
            Text(L10n("uri.match.exact")).tag(Optional(3))
            Text(L10n("uri.match.regex")).tag(Optional(4))
            Text(L10n("uri.match.never")).tag(Optional(5))
        }
        .labelsHidden()
        .fixedSize(horizontal: true, vertical: false)
    }
}
