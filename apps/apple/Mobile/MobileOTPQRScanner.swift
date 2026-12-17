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
            TextField(L10n("otp.field.label"), text: $totp, prompt: Text(L10n("otp.field.prompt")))
                .font(.body.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .clavigerLTRData()

            HStack(spacing: MobileMetrics.Spacing.section) {
                Button(L10n("otp.scan_qr"), systemImage: "qrcode.viewfinder") {
                    startCameraScan()
                }
                .buttonStyle(.borderless)

                PhotosPicker(selection: $selectedPhoto, matching: .images) {
                    Label(L10n("otp.photos"), systemImage: "photo")
                }
                .buttonStyle(.borderless)

                Button(L10n("otp.paste"), systemImage: "doc.on.clipboard") {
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
                                .clavigerLTRData()
                            Text("(\(remaining)s)")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .sheet(isPresented: $scannerPresented) {
            NavigationStack {
                MobileQRScannerSheet { scanned in
                    if let payload = OTPAuthPayload.parse(scanned) {
                        totp = payload.rawValue
                        scanError = nil
                    } else {
                        scanError = L10n("otp.error.invalid_scanned")
                    }
                    scannerPresented = false
                }
                .ignoresSafeArea()
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n("common.cancel")) {
                            scannerPresented = false
                        }
                    }
                }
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
                    scanError = L10n("otp.error.no_qr_photo")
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
            scanError = L10n("otp.error.camera_unavailable")
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .denied, .restricted:
            scanError = L10n("otp.error.camera_denied")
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
        scanError = L10n("otp.error.no_qr_clipboard")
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
        return controller
    }

    func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) {
        guard !uiViewController.isScanning else { return }
        try? uiViewController.startScanning()
    }

    static func dismantleUIViewController(_ uiViewController: DataScannerViewController, coordinator: Coordinator) {
        uiViewController.stopScanning()
    }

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
