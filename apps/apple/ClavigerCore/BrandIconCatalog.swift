import CoreGraphics
import Foundation

/// An offline-bundled official brand vector icon (24x24 SVG viewBox).
/// Sources: Simple Icons (CC0-1.0), Remix Icon (Apache-2.0), Boxicons (MIT).
/// Strictly zero network requests at runtime.
public struct BrandIcon: Sendable, Hashable, Identifiable {
    public let id: String
    public let title: String
    public let hexRGB: UInt32
    public let svgPath: String
    public let domains: [String]
    public let aliases: [String]

    public init(
        id: String,
        title: String,
        hexRGB: UInt32,
        svgPath: String,
        domains: [String],
        aliases: [String]
    ) {
        self.id = id
        self.title = title
        self.hexRGB = hexRGB
        self.svgPath = svgPath
        self.domains = domains
        self.aliases = aliases
    }

    public var red: Double { Double((hexRGB >> 16) & 0xFF) / 255.0 }
    public var green: Double { Double((hexRGB >> 8) & 0xFF) / 255.0 }
    public var blue: Double { Double(hexRGB & 0xFF) / 255.0 }

    /// WCAG 2.1 relative luminance in [0, 1].
    public var relativeLuminance: Double {
        func linearize(_ c: Double) -> Double {
            c <= 0.04045 ? (c / 12.92) : pow((c + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linearize(red) + 0.7152 * linearize(green) + 0.0722 * linearize(blue)
    }

    /// True for near-black brands (Apple, X, GitHub, Vercel, Notion, Cursor, Uber, TikTok, etc.)
    /// that need an elevated neutral container in Dark Mode so the badge never blends into the canvas.
    public var isVeryDark: Bool {
        relativeLuminance < 0.045
    }

    /// True when a dark ink glyph (#111827) provides stronger WCAG contrast than pure white
    /// on top of a bright brand background (e.g., Snapchat, Hugging Face, Meituan, Binance).
    public var prefersDarkGlyph: Bool {
        let lum = relativeLuminance
        let contrastWhite = 1.05 / (lum + 0.05)
        // Luminance of #111827 is ~0.0097
        let contrastDark = (lum + 0.05) / (0.00972 + 0.05)
        return contrastWhite < 3.0 && contrastDark > contrastWhite
    }
}

/// Offline domain- and title-based resolver for bundled official brand icons.
public enum BrandIconResolver {
    public static var allIcons: [BrandIcon] { BrandIconCatalogData.allIcons }
    public static var count: Int { BrandIconCatalogData.count }

    private struct Index: Sendable {
        let byID: [String: BrandIcon]
        let byDomain: [String: BrandIcon]
        let byAlias: [String: BrandIcon]
        let phraseAliases: [(phrase: String, isASCII: Bool, icon: BrandIcon)]

        init(icons: [BrandIcon]) {
            var idMap: [String: BrandIcon] = [:]
            var domainMap: [String: BrandIcon] = [:]
            var aliasMap: [String: BrandIcon] = [:]
            var phrases: [(String, Bool, BrandIcon)] = []
            idMap.reserveCapacity(icons.count)
            domainMap.reserveCapacity(icons.count * 2)
            aliasMap.reserveCapacity(icons.count * 2)

            for icon in icons {
                idMap[icon.id] = icon
                for d in icon.domains {
                    domainMap[d.lowercased()] = icon
                }
                for a in icon.aliases {
                    let norm = a.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !norm.isEmpty else { continue }
                    aliasMap[norm] = icon
                    let hasNonASCII = norm.unicodeScalars.contains { $0.value > 0x7F }
                    if hasNonASCII || norm.contains(" ") {
                        phrases.append((norm, !hasNonASCII, icon))
                    }
                }
            }
            // Longest phrases first so specific matches ("谷歌邮箱", "google drive") beat generic ("谷歌", "google").
            phrases.sort { $0.0.count > $1.0.count }

            self.byID = idMap
            self.byDomain = domainMap
            self.byAlias = aliasMap
            self.phraseAliases = phrases
        }
    }

    private static let index = Index(icons: BrandIconCatalogData.allIcons)

    public static func icon(id: String) -> BrandIcon? {
        index.byID[id.lowercased()]
    }

    /// Resolves a bundled brand icon using subdomain-first host matching, then normalized title aliases.
    /// Returns `nil` when no bundled brand matches so callers gracefully fall back to a monogram.
    public static func resolve(name: String, host: String?, uris: [String] = []) -> BrandIcon? {
        if let host, !host.isEmpty {
            if let hit = lookupHost(extractNormalizedHost(host)) {
                return hit
            }
        }
        for uri in uris where !uri.isEmpty {
            if let hit = lookupHost(extractNormalizedHost(uri)) {
                return hit
            }
        }
        return lookupTitle(name)
    }

    public static func extractNormalizedHost(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !s.isEmpty else { return "" }
        if s.hasPrefix("androidapp://") {
            return ""
        }
        if s.contains("://") {
            if let url = URL(string: s), let host = url.host?.lowercased(), !host.isEmpty {
                s = host
            } else if let range = s.range(of: "://") {
                s = String(s[range.upperBound...])
            }
        }
        if let sep = s.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            s = String(s[..<sep])
        }
        if let at = s.lastIndex(of: "@") {
            s = String(s[s.index(after: at)...])
        }
        if let colon = s.lastIndex(of: ":") {
            let portPart = s[s.index(after: colon)...]
            if !portPart.isEmpty && portPart.allSatisfy(\.isNumber) {
                s = String(s[..<colon])
            }
        }
        while s.hasSuffix(".") {
            s.removeLast()
        }
        return s
    }

    private static func lookupHost(_ host: String) -> BrandIcon? {
        guard !host.isEmpty, host.contains(".") else { return nil }
        let candidates: [String] = host.hasPrefix("www.") ? [host, String(host.dropFirst(4))] : [host]
        for candidate in candidates {
            let labels = candidate.split(separator: ".").map(String.init)
            guard labels.count >= 2 else { continue }
            for i in 0...(labels.count - 2) {
                let slice = labels[i...].joined(separator: ".")
                if let hit = index.byDomain[slice] {
                    return hit
                }
            }
        }
        return nil
    }

    private static func lookupTitle(_ rawName: String) -> BrandIcon? {
        let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }

        if trimmed == "x" {
            return index.byID["x"]
        }
        if let exact = index.byAlias[trimmed] ?? index.byID[trimmed] {
            return exact
        }

        // Check for embedded domain-like tokens in title (e.g., "mail.google.com - work")
        for token in trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "(" || $0 == ")" || $0 == "[" || $0 == "]" || $0 == "," || $0 == ";" }) {
            let candidate = String(token)
            if candidate.contains(".") {
                if let hit = lookupHost(extractNormalizedHost(candidate)) {
                    return hit
                }
            }
        }

        // Multi-word phrases & CJK brand names (longest first)
        for entry in index.phraseAliases {
            if trimmed.contains(entry.phrase) {
                if entry.isASCII {
                    if matchesASCIIBoundary(haystack: trimmed, needle: entry.phrase) {
                        return entry.icon
                    }
                } else {
                    return entry.icon
                }
            }
        }

        // Single word-boundary tokens (minimum length 2 to avoid matching single letters like "x")
        let words = trimmed.split(whereSeparator: { ch in
            !(ch.isASCII && (ch.isLetter || ch.isNumber || ch == "+"))
        })
        for word in words where word.count >= 2 {
            let key = String(word)
            if let hit = index.byAlias[key] ?? index.byID[key] {
                return hit
            }
        }

        return nil
    }

    private static func matchesASCIIBoundary(haystack: String, needle: String) -> Bool {
        var searchStart = haystack.startIndex
        while let range = haystack.range(of: needle, range: searchStart..<haystack.endIndex) {
            let leftOK: Bool = if range.lowerBound == haystack.startIndex {
                true
            } else {
                !isASCIIAlphaNum(haystack[haystack.index(before: range.lowerBound)])
            }
            let rightOK: Bool = if range.upperBound == haystack.endIndex {
                true
            } else {
                !isASCIIAlphaNum(haystack[range.upperBound])
            }
            if leftOK && rightOK {
                return true
            }
            searchStart = range.upperBound
        }
        return false
    }

    private static func isASCIIAlphaNum(_ ch: Character) -> Bool {
        ch.isASCII && (ch.isLetter || ch.isNumber)
    }
}

// MARK: - W3C SVG Path Data Parser (24x24 viewBox -> CGPath)

public enum SVGPathParseError: Error, Sendable, Equatable {
    case emptyPath
    case unexpectedCharacter(Character)
    case unexpectedEndOfInput
    case invalidNumber
    case invalidArcFlag
    case unknownCommand(Character)
}

public enum SVGPathParser {
    private final class PathCache: @unchecked Sendable {
        private let lock = NSLock()
        private var storage: [String: CGPath] = [:]

        func path(for icon: BrandIcon) -> CGPath? {
            lock.lock()
            if let cached = storage[icon.id] {
                lock.unlock()
                return cached
            }
            lock.unlock()

            guard let parsed = try? SVGPathParser.parse(icon.svgPath) else {
                return nil
            }
            lock.lock()
            storage[icon.id] = parsed
            lock.unlock()
            return parsed
        }
    }

    private static let cache = PathCache()

    /// Returns a cached 24x24 CGPath for a bundled brand icon.
    public static func cachedPath(for icon: BrandIcon) -> CGPath? {
        cache.path(for: icon)
    }

    /// Parses an SVG `d` path string into an immutable `CGPath`.
    /// Supports M/m, L/l, H/h, V/v, C/c, S/s, Q/q, T/t, A/a (including packed arc flags), and Z/z.
    public static func parse(_ d: String) throws -> CGPath {
        let bytes = Array(d.utf8)
        guard !bytes.isEmpty else { throw SVGPathParseError.emptyPath }

        let path = CGMutablePath()
        var idx = 0
        var current = CGPoint.zero
        var subpathStart = CGPoint.zero
        var lastCubicControl: CGPoint? = nil
        var lastQuadControl: CGPoint? = nil
        var lastCommand: UInt8 = 0
        var activeCommand: UInt8 = 0

        func skipSeparators() {
            while idx < bytes.count {
                let b = bytes[idx]
                if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D || b == 0x2C {
                    idx += 1
                } else {
                    break
                }
            }
        }

        func isCommandByte(_ b: UInt8) -> Bool {
            switch b {
            case 0x4D, 0x6D, // M m
                 0x4C, 0x6C, // L l
                 0x48, 0x68, // H h
                 0x56, 0x76, // V v
                 0x43, 0x63, // C c
                 0x53, 0x73, // S s
                 0x51, 0x71, // Q q
                 0x54, 0x74, // T t
                 0x41, 0x61, // A a
                 0x5A, 0x7A: // Z z
                return true
            default:
                return false
            }
        }

        func hasNextNumber() -> Bool {
            skipSeparators()
            guard idx < bytes.count else { return false }
            let b = bytes[idx]
            return (b >= 0x30 && b <= 0x39) || b == 0x2D || b == 0x2B || b == 0x2E
        }

        func readNumber() throws -> CGFloat {
            skipSeparators()
            guard idx < bytes.count else { throw SVGPathParseError.unexpectedEndOfInput }
            let start = idx
            if bytes[idx] == 0x2D || bytes[idx] == 0x2B {
                idx += 1
            }
            var hasDigits = false
            while idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 {
                hasDigits = true
                idx += 1
            }
            if idx < bytes.count && bytes[idx] == 0x2E {
                idx += 1
                while idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 {
                    hasDigits = true
                    idx += 1
                }
            }
            guard hasDigits else { throw SVGPathParseError.invalidNumber }
            if idx < bytes.count && (bytes[idx] == 0x65 || bytes[idx] == 0x45) {
                let expPos = idx
                idx += 1
                if idx < bytes.count && (bytes[idx] == 0x2D || bytes[idx] == 0x2B) {
                    idx += 1
                }
                var expDigits = false
                while idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 {
                    expDigits = true
                    idx += 1
                }
                if !expDigits {
                    idx = expPos
                }
            }
            let slice = String(decoding: bytes[start..<idx], as: UTF8.self)
            guard let value = Double(slice), value.isFinite else {
                throw SVGPathParseError.invalidNumber
            }
            return CGFloat(value)
        }

        func readArcFlag() throws -> Bool {
            skipSeparators()
            guard idx < bytes.count else { throw SVGPathParseError.unexpectedEndOfInput }
            let b = bytes[idx]
            if b == 0x30 {
                idx += 1
                return false
            } else if b == 0x31 {
                idx += 1
                return true
            }
            throw SVGPathParseError.invalidArcFlag
        }

        while true {
            skipSeparators()
            guard idx < bytes.count else { break }
            let b = bytes[idx]
            if isCommandByte(b) {
                activeCommand = b
                idx += 1
            } else if activeCommand == 0 {
                throw SVGPathParseError.unexpectedCharacter(Character(UnicodeScalar(b)))
            }

            switch activeCommand {
            case 0x4D, 0x6D: // M, m
                let relative = (activeCommand == 0x6D)
                let x = try readNumber()
                let y = try readNumber()
                let pt = relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
                path.move(to: pt)
                current = pt
                subpathStart = pt
                lastCubicControl = nil
                lastQuadControl = nil
                lastCommand = activeCommand
                // Implicit subsequent coordinate pairs are treated as L / l
                activeCommand = relative ? 0x6C : 0x4C

            case 0x4C, 0x6C: // L, l
                let relative = (activeCommand == 0x6C)
                repeat {
                    let x = try readNumber()
                    let y = try readNumber()
                    let pt = relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
                    path.addLine(to: pt)
                    current = pt
                } while hasNextNumber()
                lastCubicControl = nil
                lastQuadControl = nil
                lastCommand = activeCommand

            case 0x48, 0x68: // H, h
                let relative = (activeCommand == 0x68)
                repeat {
                    let x = try readNumber()
                    let pt = CGPoint(x: relative ? current.x + x : x, y: current.y)
                    path.addLine(to: pt)
                    current = pt
                } while hasNextNumber()
                lastCubicControl = nil
                lastQuadControl = nil
                lastCommand = activeCommand

            case 0x56, 0x76: // V, v
                let relative = (activeCommand == 0x76)
                repeat {
                    let y = try readNumber()
                    let pt = CGPoint(x: current.x, y: relative ? current.y + y : y)
                    path.addLine(to: pt)
                    current = pt
                } while hasNextNumber()
                lastCubicControl = nil
                lastQuadControl = nil
                lastCommand = activeCommand

            case 0x43, 0x63: // C, c
                let relative = (activeCommand == 0x63)
                repeat {
                    let x1 = try readNumber()
                    let y1 = try readNumber()
                    let x2 = try readNumber()
                    let y2 = try readNumber()
                    let x = try readNumber()
                    let y = try readNumber()
                    let c1 = relative ? CGPoint(x: current.x + x1, y: current.y + y1) : CGPoint(x: x1, y: y1)
                    let c2 = relative ? CGPoint(x: current.x + x2, y: current.y + y2) : CGPoint(x: x2, y: y2)
                    let end = relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
                    path.addCurve(to: end, control1: c1, control2: c2)
                    current = end
                    lastCubicControl = c2
                    lastQuadControl = nil
                    lastCommand = activeCommand
                } while hasNextNumber()

            case 0x53, 0x73: // S, s
                let relative = (activeCommand == 0x73)
                repeat {
                    let c1: CGPoint
                    if let prev = lastCubicControl,
                       lastCommand == 0x43 || lastCommand == 0x63 || lastCommand == 0x53 || lastCommand == 0x73 {
                        c1 = CGPoint(x: 2 * current.x - prev.x, y: 2 * current.y - prev.y)
                    } else {
                        c1 = current
                    }
                    let x2 = try readNumber()
                    let y2 = try readNumber()
                    let x = try readNumber()
                    let y = try readNumber()
                    let c2 = relative ? CGPoint(x: current.x + x2, y: current.y + y2) : CGPoint(x: x2, y: y2)
                    let end = relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
                    path.addCurve(to: end, control1: c1, control2: c2)
                    current = end
                    lastCubicControl = c2
                    lastQuadControl = nil
                    lastCommand = activeCommand
                } while hasNextNumber()

            case 0x51, 0x71: // Q, q
                let relative = (activeCommand == 0x71)
                repeat {
                    let x1 = try readNumber()
                    let y1 = try readNumber()
                    let x = try readNumber()
                    let y = try readNumber()
                    let ctrl = relative ? CGPoint(x: current.x + x1, y: current.y + y1) : CGPoint(x: x1, y: y1)
                    let end = relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
                    path.addQuadCurve(to: end, control: ctrl)
                    current = end
                    lastQuadControl = ctrl
                    lastCubicControl = nil
                    lastCommand = activeCommand
                } while hasNextNumber()

            case 0x54, 0x74: // T, t
                let relative = (activeCommand == 0x74)
                repeat {
                    let ctrl: CGPoint
                    if let prev = lastQuadControl,
                       lastCommand == 0x51 || lastCommand == 0x71 || lastCommand == 0x54 || lastCommand == 0x74 {
                        ctrl = CGPoint(x: 2 * current.x - prev.x, y: 2 * current.y - prev.y)
                    } else {
                        ctrl = current
                    }
                    let x = try readNumber()
                    let y = try readNumber()
                    let end = relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
                    path.addQuadCurve(to: end, control: ctrl)
                    current = end
                    lastQuadControl = ctrl
                    lastCubicControl = nil
                    lastCommand = activeCommand
                } while hasNextNumber()

            case 0x41, 0x61: // A, a
                let relative = (activeCommand == 0x61)
                repeat {
                    let rx = try readNumber()
                    let ry = try readNumber()
                    let xAxisRotation = try readNumber()
                    let largeArc = try readArcFlag()
                    let sweep = try readArcFlag()
                    let x = try readNumber()
                    let y = try readNumber()
                    let end = relative ? CGPoint(x: current.x + x, y: current.y + y) : CGPoint(x: x, y: y)
                    appendSVGArc(
                        to: path,
                        from: current,
                        to: end,
                        rx: rx,
                        ry: ry,
                        xAxisRotationDegrees: xAxisRotation,
                        largeArc: largeArc,
                        sweep: sweep
                    )
                    current = end
                    lastCubicControl = nil
                    lastQuadControl = nil
                    lastCommand = activeCommand
                } while hasNextNumber()

            case 0x5A, 0x7A: // Z, z
                path.closeSubpath()
                current = subpathStart
                lastCubicControl = nil
                lastQuadControl = nil
                lastCommand = activeCommand
                activeCommand = 0

            default:
                throw SVGPathParseError.unknownCommand(Character(UnicodeScalar(activeCommand)))
            }
        }

        guard !path.isEmpty else { throw SVGPathParseError.emptyPath }
        return path.copy() ?? path
    }

    /// W3C SVG 1.1 F.6.5 / F.6.6 endpoint-to-center elliptical arc conversion to cubic Beziers.
    private static func appendSVGArc(
        to path: CGMutablePath,
        from p1: CGPoint,
        to p2: CGPoint,
        rx rawRx: CGFloat,
        ry rawRy: CGFloat,
        xAxisRotationDegrees: CGFloat,
        largeArc: Bool,
        sweep: Bool
    ) {
        if p1 == p2 { return }
        var rx = abs(Double(rawRx))
        var ry = abs(Double(rawRy))
        if rx < 1e-9 || ry < 1e-9 {
            path.addLine(to: p2)
            return
        }

        let phi = Double(xAxisRotationDegrees) * .pi / 180.0
        let cosPhi = cos(phi)
        let sinPhi = sin(phi)

        let dx2 = Double(p1.x - p2.x) / 2.0
        let dy2 = Double(p1.y - p2.y) / 2.0
        let x1p = cosPhi * dx2 + sinPhi * dy2
        let y1p = -sinPhi * dx2 + cosPhi * dy2

        // Ensure radii are large enough
        let lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry)
        if lambda > 1.0 {
            let scale = sqrt(lambda)
            rx *= scale
            ry *= scale
        }

        let rx2 = rx * rx
        let ry2 = ry * ry
        let x1p2 = x1p * x1p
        let y1p2 = y1p * y1p

        let num = max(0.0, rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2)
        let den = rx2 * y1p2 + ry2 * x1p2
        let factor = (den < 1e-12) ? 0.0 : sqrt(num / den) * (largeArc == sweep ? -1.0 : 1.0)

        let cxp = factor * (rx * y1p / ry)
        let cyp = factor * (-ry * x1p / rx)

        let cx = cosPhi * cxp - sinPhi * cyp + Double(p1.x + p2.x) / 2.0
        let cy = sinPhi * cxp + cosPhi * cyp + Double(p1.y + p2.y) / 2.0

        func angleBetween(ux: Double, uy: Double, vx: Double, vy: Double) -> Double {
            let dot = ux * vx + uy * vy
            let mag = sqrt((ux * ux + uy * uy) * (vx * vx + vy * vy))
            let cosVal = max(-1.0, min(1.0, mag < 1e-12 ? 1.0 : dot / mag))
            let sign = (ux * vy - uy * vx) < 0 ? -1.0 : 1.0
            return sign * acos(cosVal)
        }

        let ux = (x1p - cxp) / rx
        let uy = (y1p - cyp) / ry
        let vx = (-x1p - cxp) / rx
        let vy = (-y1p - cyp) / ry

        let theta1 = angleBetween(ux: 1.0, uy: 0.0, vx: ux, vy: uy)
        var dTheta = angleBetween(ux: ux, uy: uy, vx: vx, vy: vy)
        if !sweep && dTheta > 0 {
            dTheta -= 2.0 * .pi
        } else if sweep && dTheta < 0 {
            dTheta += 2.0 * .pi
        }

        let segments = max(1, Int(ceil(abs(dTheta) / (.pi / 2.0))))
        let delta = dTheta / Double(segments)
        let alpha = (4.0 / 3.0) * tan(delta / 4.0)

        func mapPoint(x: Double, y: Double) -> CGPoint {
            CGPoint(
                x: CGFloat(cosPhi * rx * x - sinPhi * ry * y + cx),
                y: CGFloat(sinPhi * rx * x + cosPhi * ry * y + cy)
            )
        }

        for seg in 0..<segments {
            let t1 = theta1 + Double(seg) * delta
            let t2 = t1 + delta
            let cos1 = cos(t1)
            let sin1 = sin(t1)
            let cos2 = cos(t2)
            let sin2 = sin(t2)

            let cp1 = mapPoint(x: cos1 - alpha * sin1, y: sin1 + alpha * cos1)
            let cp2 = mapPoint(x: cos2 + alpha * sin2, y: sin2 - alpha * cos2)
            let endPt = (seg == segments - 1) ? p2 : mapPoint(x: cos2, y: sin2)
            path.addCurve(to: endPt, control1: cp1, control2: cp2)
        }
    }
}
