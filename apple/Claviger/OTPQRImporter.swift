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
            .accessibilityLabel("Password strength: \(strength.label)")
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
            Text("Generate Password").font(.headline)
            Text(preview)
                .font(.body.monospaced())
                .textSelection(.enabled)
                .padding(ClavigerMetrics.Spacing.sm)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous))
                .frame(maxWidth: .infinity, alignment: .leading)
            Stepper("Length: \(options.length)", value: $options.length, in: 8...64)
            Toggle("Uppercase", isOn: $options.uppercase)
            Toggle("Lowercase", isOn: $options.lowercase)
            Toggle("Digits", isOn: $options.digits)
            Toggle("Symbols", isOn: $options.symbols)
            Toggle("Avoid ambiguous (O, 0, I, l, 1)", isOn: $options.avoidAmbiguous)
            HStack {
                Button("Regenerate", systemImage: "arrow.clockwise", action: regenerate)
                    .labelStyle(.iconOnly)
                    .help("Regenerate password")
                    .accessibilityLabel("Regenerate password")
                Spacer()
                Button("Use Password") {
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
                TextField("Authenticator Key (TOTP)", text: $totp, prompt: Text("otpauth://… or Base32 secret"))
                    .font(.body.monospaced())
                Button("Scan QR on Screen", systemImage: "qrcode.viewfinder") {
                    scanFromScreen()
                }
                .buttonStyle(.borderless)
                .labelStyle(.iconOnly)
                .help("Scan QR Code on Screen")
                .accessibilityLabel("Scan QR Code on Screen")
                .disabled(scanning)

                Button("Paste QR or Key", systemImage: "doc.on.clipboard") {
                    pasteFromClipboard()
                }
                .buttonStyle(.borderless)
                .labelStyle(.iconOnly)
                .help("Paste QR Image or otpauth:// from Clipboard")
                .accessibilityLabel("Paste QR Image or Key from Clipboard")

                Button("Import QR Image", systemImage: "photo") {
                    importFromFile()
                }
                .buttonStyle(.borderless)
                .labelStyle(.iconOnly)
                .help("Import QR Code Image File")
                .accessibilityLabel("Import QR Code Image File")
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
                        .accessibilityLabel("Live one-time code preview \(code.code), \(remaining) seconds remaining")
                    }
                }
            }
        }
    }

    private func scanFromScreen() {
        scanError = nil
        scanning = true
        let tmpURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("claviger-qr-\(UUID().uuidString).png")
        Task.detached(priority: .userInitiated) {
            defer { try? FileManager.default.removeItem(at: tmpURL) }
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
            process.arguments = ["-i", "-x", tmpURL.path]
            do {
                try process.run()
                process.waitUntilExit()
            } catch {
                await MainActor.run {
                    scanning = false
                    scanError = "Could not start screen capture."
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
                    scanError = "No valid authenticator QR code found in selection."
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
        scanError = "Clipboard does not contain a valid QR image or otpauth:// key."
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
            scanError = "No valid authenticator QR code found in image."
            return
        }
        totp = payload.rawValue
    }
}

struct URIMatchPicker: View {
    @Binding var match: Int?

    var body: some View {
        Picker("Match", selection: $match) {
            Text("Default").tag(nil as Int?)
            Text("Base Domain").tag(Optional(0))
            Text("Host").tag(Optional(1))
            Text("Starts With").tag(Optional(2))
            Text("Exact").tag(Optional(3))
            Text("Regex").tag(Optional(4))
            Text("Never").tag(Optional(5))
        }
        .labelsHidden()
        .fixedSize(horizontal: true, vertical: false)
    }
}
