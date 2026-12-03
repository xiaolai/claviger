import Foundation
import Testing

@Test func clavigerViewsContainZeroHandRolledStyleMagicNumbers() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let clavigerDir = thisFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Claviger")

    let files = try FileManager.default.contentsOfDirectory(at: clavigerDir, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "swift" }
        .filter { !["ClavigerMetrics.swift", "FixtureRunner.swift"].contains($0.lastPathComponent) }
        .sorted { $0.lastPathComponent < $1.lastPathComponent }

    #expect(!files.isEmpty)

    let pattern = #"(?:\.padding\(|\.frame\(|cornerRadius:|spacing:|\.font\(\.system\(size:|\.opacity\(|lineWidth:|EdgeInsets\(|CGSize\(|NSSize\(|NSRect\(|\.shadow\(|GridItem\(|\.lineLimit\(\d+\.\.\.\d+\))"#
    let triggerRegex = try NSRegularExpression(pattern: pattern)
    let tokenStripRegex = try NSRegularExpression(pattern: #"ClavigerMetrics\.[A-Za-z0-9_.]+"#)
    let numberRegex = try NSRegularExpression(pattern: #"\b\d+(?:\.\d+)?\b"#)

    var violations = [String]()
    for file in files {
        let content = try String(contentsOf: file, encoding: .utf8)
        for (idx, rawLine) in content.components(separatedBy: .newlines).enumerated() {
            let line = rawLine.components(separatedBy: "//").first ?? rawLine
            let fullRange = NSRange(line.startIndex..<line.endIndex, in: line)
            guard triggerRegex.firstMatch(in: line, range: fullRange) != nil else { continue }
            let stripped = tokenStripRegex.stringByReplacingMatches(in: line, range: fullRange, withTemplate: "")
            let strippedRange = NSRange(stripped.startIndex..<stripped.endIndex, in: stripped)
            if numberRegex.firstMatch(in: stripped, range: strippedRange) != nil {
                violations.append("\(file.lastPathComponent):\(idx + 1): \(rawLine.trimmingCharacters(in: .whitespaces))")
            }
        }
    }

    #expect(violations.isEmpty, "Found hand-rolled style magic numbers:\n\(violations.joined(separator: "\n"))")
}
