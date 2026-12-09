#if os(iOS)
import AVFoundation
import PhotosUI
import SwiftUI
import UIKit
import VisionKit

struct MobileOTPFieldEditor: View {
    @Binding var totp: String
    @State private var scannerPresented = false
    @State private var selectedPhoto: PhotosPickerItem?
    @State private var scanError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.sm) {
            TextField("Authenticator Key (TOTP)", text: $totp, prompt: Text("otpauth://… or Base32 secret"))
                .font(.body.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

            HStack(spacing: MobileMetrics.Spacing.section) {
                Button("Scan QR", systemImage: "qrcode.viewfinder") {
                    startCameraScan()
                }
                .buttonStyle(.borderless)

                PhotosPicker(selection: $selectedPhoto, matching: .images) {
                    Label("Photos", systemImage: "photo")
                }
                .buttonStyle(.borderless)

                Button("Paste", systemImage: "doc.on.clipboard") {
                    pasteFromClipboard()
                }
                .buttonStyle(.borderless)
            }
            .font(.subheadline)

            if let scanError {
                Label(scanError, systemImage: "exclamationmark.circle")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            if OTPAuthPayload.parse(totp) != nil {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    if let code = OTPAuthPayload.previewCode(for: totp, at: context.date) {
                        let period = max(Int(code.period), 1)
                        let remaining = period - (Int(context.date.timeIntervalSince1970) % period)
                        HStack(spacing: MobileMetrics.Spacing.sm) {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                                .font(.caption)
                            Text(code.code)
                                .font(.callout.weight(.medium).monospacedDigit())
                            Text("(\(remaining)s)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .sheet(isPresented: $scannerPresented) {
            MobileQRScannerSheet { scanned in
                if let payload = OTPAuthPayload.parse(scanned) {
                    totp = payload.rawValue
                    scanError = nil
                } else {
                    scanError = "Scanned QR code is not a valid authenticator key."
                }
                scannerPresented = false
            }
        }
        .onChange(of: selectedPhoto) {
            guard let item = selectedPhoto else { return }
            selectedPhoto = nil
            Task {
                guard let data = try? await item.loadTransferable(type: Data.self),
                      let uiImage = UIImage(data: data),
                      let cgImage = uiImage.cgImage,
                      let payload = OTPAuthPayload.extractQRPayload(from: cgImage) else {
                    scanError = "No valid authenticator QR code found in selected photo."
                    return
                }
                totp = payload.rawValue
                scanError = nil
            }
        }
    }

    private func startCameraScan() {
        scanError = nil
        guard DataScannerViewController.isSupported, DataScannerViewController.isAvailable else {
            scanError = "Camera QR scanning is unavailable on this device. Use Photos or Paste instead."
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .denied, .restricted:
            scanError = "Camera access is denied. Enable Camera access in Settings or use Photos/Paste."
        default:
            scannerPresented = true
        }
    }

    private func pasteFromClipboard() {
        scanError = nil
        let pb = UIPasteboard.general
        if let image = pb.image, let cgImage = image.cgImage,
           let payload = OTPAuthPayload.extractQRPayload(from: cgImage) {
            totp = payload.rawValue
            return
        }
        if let text = pb.string, let payload = OTPAuthPayload.parse(text) {
            totp = payload.rawValue
            return
        }
        scanError = "Clipboard does not contain a valid QR image or otpauth:// key."
    }
}

struct MobileQRScannerSheet: UIViewControllerRepresentable {
    let onScan: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onScan: onScan) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let controller = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isHighlightingEnabled: true
        )
        controller.delegate = context.coordinator
        try? controller.startScanning()
        return controller
    }

    func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) {}

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let onScan: (String) -> Void
        private var delivered = false

        init(onScan: @escaping (String) -> Void) { self.onScan = onScan }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !delivered else { return }
            for item in addedItems {
                if case .barcode(let barcode) = item, let payload = barcode.payloadStringValue {
                    delivered = true
                    dataScanner.stopScanning()
                    onScan(payload)
                    return
                }
            }
        }
    }
}
#endif
