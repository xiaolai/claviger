#if os(iOS)
import AVFoundation
import PhotosUI
import SwiftUI
import UIKit
import VisionKit

struct MobileOTPFieldEditor: View {
    @Binding var totp: String
    var startScanner: Bool = false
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

            HStack(spacing: MobileMetrics.Inset.section) {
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
        .onAppear {
            if startScanner {
                scannerPresented = true
            }
        }
        .sheet(isPresented: $scannerPresented) {
            NavigationStack {
                MobileQRScannerSheet(
                    onScan: { scanned in
                        if let payload = OTPAuthPayload.parse(scanned) {
                            totp = payload.rawValue
                            scanError = nil
                        } else {
                            scanError = L10n("otp.error.invalid_scanned")
                        }
                        scannerPresented = false
                    },
                    onFailure: { message in
                        scanError = message
                        scannerPresented = false
                    }
                )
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
    var cameraDeniedKey: String = "otp.error.camera_denied"
    var cameraUnavailableKey: String = "otp.error.camera_unavailable"
    let onScan: (String) -> Void
    let onFailure: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(
            cameraDeniedKey: cameraDeniedKey,
            cameraUnavailableKey: cameraUnavailableKey,
            onScan: onScan,
            onFailure: onFailure
        )
    }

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
        guard !uiViewController.isScanning, !context.coordinator.hasTerminated else { return }
        guard DataScannerViewController.isSupported, DataScannerViewController.isAvailable else {
            context.coordinator.fail(with: L10n(cameraUnavailableKey))
            return
        }
        do {
            try uiViewController.startScanning()
        } catch {
            context.coordinator.fail(with: L10n(cameraUnavailableKey))
        }
    }

    static func dismantleUIViewController(_ uiViewController: DataScannerViewController, coordinator: Coordinator) {
        uiViewController.stopScanning()
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let cameraDeniedKey: String
        let cameraUnavailableKey: String
        let onScan: (String) -> Void
        let onFailure: (String) -> Void
        private var delivered = false
        private var failed = false

        var hasTerminated: Bool { delivered || failed }

        init(cameraDeniedKey: String, cameraUnavailableKey: String, onScan: @escaping (String) -> Void, onFailure: @escaping (String) -> Void) {
            self.cameraDeniedKey = cameraDeniedKey
            self.cameraUnavailableKey = cameraUnavailableKey
            self.onScan = onScan
            self.onFailure = onFailure
        }

        func fail(with message: String) {
            guard !delivered, !failed else { return }
            failed = true
            let callback = onFailure
            Task { @MainActor in
                callback(message)
            }
        }

        func dataScanner(_ dataScanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            dataScanner.stopScanning()
            let message = error == .cameraRestricted ? L10n(cameraDeniedKey) : L10n(cameraUnavailableKey)
            fail(with: message)
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !delivered, !failed else { return }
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
