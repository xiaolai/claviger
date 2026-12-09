import CoreGraphics
import CoreImage
import CoreText
import Foundation

public struct EmergencyKitContent: Sendable {
    public let vaultName: String
    public let isLocalVault: Bool
    public let vaultLocation: String
    public let accountEmail: String?
    public let serverURL: String?
    public let keyfileBackupHex: String?
    public let generatedAt: Date

    public init(
        vaultName: String,
        isLocalVault: Bool,
        vaultLocation: String,
        accountEmail: String? = nil,
        serverURL: String? = nil,
        keyfileBackupHex: String? = nil,
        generatedAt: Date = Date()
    ) {
        self.vaultName = vaultName
        self.isLocalVault = isLocalVault
        self.vaultLocation = vaultLocation
        self.accountEmail = accountEmail
        self.serverURL = serverURL
        self.keyfileBackupHex = keyfileBackupHex
        self.generatedAt = generatedAt
    }
}

public enum EmergencyKitPDFError: Error, LocalizedError, Sendable {
    case renderingFailed
    case writeFailed

    public var errorDescription: String? {
        switch self {
        case .renderingFailed: "Could not render Emergency Kit PDF."
        case .writeFailed: "Could not save Emergency Kit PDF with 0600 permissions."
        }
    }
}

/// Pure-CoreGraphics single-page US Letter Cryptographic Emergency Kit PDF generator.
/// Never prints the user's master password — leaves a dedicated handwritten box instead.
public enum EmergencyKitPDF {
    public static func render(_ content: EmergencyKitContent) throws -> Data {
        let data = NSMutableData()
        var mediaBox = CGRect(x: 0, y: 0, width: 612, height: 792) // US Letter (8.5 × 11 in)
        guard let consumer = CGDataConsumer(data: data as CFMutableData),
              let ctx = CGContext(consumer: consumer, mediaBox: &mediaBox, nil) else {
            throw EmergencyKitPDFError.renderingFailed
        }

        ctx.beginPDFPage(nil)
        let margin: CGFloat = 48
        let contentWidth = mediaBox.width - margin * 2
        var cursorY: CGFloat = mediaBox.height - margin

        let accentColor = CGColor(srgbRed: 0.10, green: 0.38, blue: 0.85, alpha: 1.0)
        let darkInk = CGColor(srgbRed: 0.10, green: 0.12, blue: 0.15, alpha: 1.0)
        let mutedInk = CGColor(srgbRed: 0.40, green: 0.44, blue: 0.50, alpha: 1.0)
        let borderGray = CGColor(srgbRed: 0.82, green: 0.85, blue: 0.89, alpha: 1.0)
        let cardFill = CGColor(srgbRed: 0.96, green: 0.97, blue: 0.99, alpha: 1.0)
        let warnFill = CGColor(srgbRed: 1.0, green: 0.97, blue: 0.91, alpha: 1.0)
        let warnBorder = CGColor(srgbRed: 0.88, green: 0.62, blue: 0.16, alpha: 1.0)

        // Header accent bar
        ctx.setFillColor(accentColor)
        ctx.fill(CGRect(x: margin, y: cursorY - 6, width: contentWidth, height: 6))
        cursorY -= 24

        // Title & Subtitle
        cursorY = drawText(
            "Claviger Cryptographic Emergency Kit",
            in: ctx, x: margin, topY: cursorY, width: contentWidth,
            fontName: "Helvetica-Bold", fontSize: 22, color: darkInk
        )
        cursorY -= 4

        let dateStr = ISO8601DateFormatter().string(from: content.generatedAt)
        cursorY = drawText(
            "Keep this sheet in a physical safe or lockbox. Generated \(dateStr).",
            in: ctx, x: margin, topY: cursorY, width: contentWidth,
            fontName: "Helvetica", fontSize: 10, color: mutedInk
        )
        cursorY -= 18

        // Vault Details Card
        let cardHeight: CGFloat = content.isLocalVault ? 118 : 138
        let cardRect = CGRect(x: margin, y: cursorY - cardHeight, width: contentWidth, height: cardHeight)
        drawRoundedRect(ctx, rect: cardRect, radius: 8, fill: cardFill, stroke: borderGray)

        var innerY = cursorY - 14
        innerY = drawText(
            "VAULT METADATA",
            in: ctx, x: margin + 14, topY: innerY, width: contentWidth - 28,
            fontName: "Helvetica-Bold", fontSize: 9.5, color: accentColor
        )
        innerY -= 6
        innerY = drawKeyValue("Vault Name:", content.vaultName, in: ctx, x: margin + 14, topY: innerY, width: contentWidth - 28, dark: darkInk, muted: mutedInk)
        innerY = drawKeyValue("Storage Mode:", content.isLocalVault ? "Local Encrypted File (.claviger)" : "Vaultwarden / Bitwarden Server", in: ctx, x: margin + 14, topY: innerY, width: contentWidth - 28, dark: darkInk, muted: mutedInk)
        if let server = content.serverURL, !server.isEmpty {
            innerY = drawKeyValue("Server URL:", server, in: ctx, x: margin + 14, topY: innerY, width: contentWidth - 28, dark: darkInk, muted: mutedInk)
        }
        if let email = content.accountEmail, !email.isEmpty {
            innerY = drawKeyValue("Account Email:", email, in: ctx, x: margin + 14, topY: innerY, width: contentWidth - 28, dark: darkInk, muted: mutedInk)
        }
        _ = drawKeyValue("Vault Path:", content.vaultLocation, in: ctx, x: margin + 14, topY: innerY, width: contentWidth - 28, dark: darkInk, muted: mutedInk)
        cursorY -= (cardHeight + 16)

        // Handwritten Master Password Box
        let pwBoxHeight: CGFloat = 78
        let pwRect = CGRect(x: margin, y: cursorY - pwBoxHeight, width: contentWidth, height: pwBoxHeight)
        drawRoundedRect(ctx, rect: pwRect, radius: 8, fill: warnFill, stroke: warnBorder)
        var pwY = cursorY - 14
        pwY = drawText(
            "MASTER PASSWORD (WRITE BY HAND — NEVER PRINTED AUTOMATICALLY)",
            in: ctx, x: margin + 14, topY: pwY, width: contentWidth - 28,
            fontName: "Helvetica-Bold", fontSize: 9.5, color: darkInk
        )
        ctx.setStrokeColor(borderGray)
        ctx.setLineWidth(1)
        ctx.move(to: CGPoint(x: margin + 14, y: cursorY - pwBoxHeight + 22))
        ctx.addLine(to: CGPoint(x: margin + contentWidth - 14, y: cursorY - pwBoxHeight + 22))
        ctx.strokePath()
        cursorY -= (pwBoxHeight + 16)

        // Optional Keyfile Backup Section (with QR code)
        if let keyHex = content.keyfileBackupHex?.trimmingCharacters(in: .whitespacesAndNewlines), !keyHex.isEmpty {
            let kfHeight: CGFloat = 152
            let kfRect = CGRect(x: margin, y: cursorY - kfHeight, width: contentWidth, height: kfHeight)
            drawRoundedRect(ctx, rect: kfRect, radius: 8, fill: cardFill, stroke: borderGray)

            let qrSize: CGFloat = 112
            let textWidth = contentWidth - qrSize - 42
            var kfY = cursorY - 14
            kfY = drawText(
                "KEYFILE BACKUP (.clavigerkey)",
                in: ctx, x: margin + 14, topY: kfY, width: textWidth,
                fontName: "Helvetica-Bold", fontSize: 9.5, color: accentColor
            )
            kfY -= 4
            let previewHex = String(keyHex.prefix(256))
            _ = drawText(
                previewHex,
                in: ctx, x: margin + 14, topY: kfY, width: textWidth,
                fontName: "Courier", fontSize: 8.5, color: darkInk
            )

            if let qrImage = generateQRCode(from: keyHex) {
                let qrRect = CGRect(
                    x: margin + contentWidth - qrSize - 14,
                    y: cursorY - kfHeight + (kfHeight - qrSize) / 2,
                    width: qrSize,
                    height: qrSize
                )
                ctx.interpolationQuality = .none
                ctx.draw(qrImage, in: qrRect)
            }
            cursorY -= (kfHeight + 16)
        }

        // Recovery Instructions
        cursorY = drawText(
            "RECOVERY STEPS",
            in: ctx, x: margin, topY: cursorY, width: contentWidth,
            fontName: "Helvetica-Bold", fontSize: 11, color: darkInk
        )
        cursorY -= 6

        let steps = [
            "1. Install Claviger (macOS, iOS, Android, Windows, Linux, or claviger-cli).",
            "2. Locate your encrypted .claviger vault file (or enter your Vaultwarden server URL and account email).",
            "3. If a .clavigerkey keyfile is attached above, recreate it from the QR code or hex backup and select it alongside your vault.",
            "4. Unlock using your handwritten Master Password above. Rotate any exposed credentials immediately if this sheet was compromised."
        ]
        for step in steps {
            cursorY = drawText(
                step,
                in: ctx, x: margin, topY: cursorY, width: contentWidth,
                fontName: "Helvetica", fontSize: 10.5, color: darkInk
            )
            cursorY -= 6
        }

        // Footer
        _ = drawText(
            "Zero-Knowledge Notice: Claviger cannot recover a lost Master Password or missing .clavigerkey keyfile.",
            in: ctx, x: margin, topY: 42, width: contentWidth,
            fontName: "Helvetica-Oblique", fontSize: 9, color: mutedInk
        )

        ctx.endPDFPage()
        ctx.closePDF()
        return data as Data
    }

    public static func write(_ content: EmergencyKitContent, to url: URL) throws -> Data {
        let pdfData = try render(content)
        do {
            try DurableVaultFile.write(pdfData, to: url)
        } catch {
            throw EmergencyKitPDFError.writeFailed
        }
        return pdfData
    }

    private static func drawRoundedRect(
        _ ctx: CGContext,
        rect: CGRect,
        radius: CGFloat,
        fill: CGColor,
        stroke: CGColor
    ) {
        let path = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
        ctx.saveGState()
        ctx.addPath(path)
        ctx.setFillColor(fill)
        ctx.fillPath()
        ctx.addPath(path)
        ctx.setStrokeColor(stroke)
        ctx.setLineWidth(1)
        ctx.strokePath()
        ctx.restoreGState()
    }

    @discardableResult
    private static func drawKeyValue(
        _ key: String,
        _ value: String,
        in ctx: CGContext,
        x: CGFloat,
        topY: CGFloat,
        width: CGFloat,
        dark: CGColor,
        muted: CGColor
    ) -> CGFloat {
        let keyWidth: CGFloat = 96
        _ = drawText(key, in: ctx, x: x, topY: topY, width: keyWidth, fontName: "Helvetica-Bold", fontSize: 10, color: muted)
        let bottom = drawText(value, in: ctx, x: x + keyWidth, topY: topY, width: width - keyWidth, fontName: "Courier", fontSize: 9.5, color: dark)
        return bottom - 4
    }

    @discardableResult
    private static func drawText(
        _ string: String,
        in ctx: CGContext,
        x: CGFloat,
        topY: CGFloat,
        width: CGFloat,
        fontName: String,
        fontSize: CGFloat,
        color: CGColor
    ) -> CGFloat {
        let font = CTFontCreateWithName(fontName as CFString, fontSize, nil)
        let attrs: [NSAttributedString.Key: Any] = [
            kCTFontAttributeName as NSAttributedString.Key: font,
            kCTForegroundColorAttributeName as NSAttributedString.Key: color,
        ]
        let attrStr = CFAttributedStringCreate(nil, string as CFString, attrs as CFDictionary)!
        let framesetter = CTFramesetterCreateWithAttributedString(attrStr)
        let suggested = CTFramesetterSuggestFrameSizeWithConstraints(
            framesetter,
            CFRangeMake(0, 0),
            nil,
            CGSize(width: width, height: 400),
            nil
        )
        let height = ceil(suggested.height) + 2
        let box = CGRect(x: x, y: topY - height, width: width, height: height)
        let path = CGPath(rect: box, transform: nil)
        let frame = CTFramesetterCreateFrame(framesetter, CFRangeMake(0, 0), path, nil)
        ctx.saveGState()
        ctx.textMatrix = .identity
        CTFrameDraw(frame, ctx)
        ctx.restoreGState()
        return topY - height
    }

    private static func generateQRCode(from text: String) -> CGImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 6, y: 6))
        let ciContext = CIContext()
        return ciContext.createCGImage(scaled, from: scaled.extent)
    }
}
