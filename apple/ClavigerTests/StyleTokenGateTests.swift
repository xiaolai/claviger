import Foundation
import Testing

@Test func appleUIFoldersContainZeroHandRolledStyleMagicNumbers() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    let folders = ["Claviger", "ClavigerNSH", "CredentialProvider", "Mobile"]
    let exemptFiles: Set<String> = [
        "ClavigerMetrics.swift",
        "MobileMetrics.swift",
        "CredentialProviderMetrics.swift",
        "FixtureRunner.swift",
        "ClavigerIconComponents.swift",
    ]

    let pattern = #"(?:\.padding\(|\.frame\(|cornerRadius:|spacing:|\.font\(\.system\(size:|\.opacity\(|lineWidth:|EdgeInsets\(|CGSize\(|NSSize\(|NSRect\(|\.shadow\(|GridItem\(|\.lineLimit\(\d+\.\.\.\d+\)|\.systemFont\(ofSize:|constant:\s*-?\d+)"#
    let triggerRegex = try NSRegularExpression(pattern: pattern)
    let tokenStripRegex = try NSRegularExpression(pattern: #"(?:ClavigerMetrics|MobileMetrics|CredentialProviderMetrics)\.[A-Za-z0-9_.]+"#)
    let numberRegex = try NSRegularExpression(pattern: #"\b\d+(?:\.\d+)?\b"#)

    var totalFilesChecked = 0
    var violations = [String]()

    for folder in folders {
        let dir = appleDir.appendingPathComponent(folder)
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" }
            .filter { !exemptFiles.contains($0.lastPathComponent) }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }

        #expect(!files.isEmpty, "Expected Swift files in apple/\(folder)")
        totalFilesChecked += files.count

        for file in files {
            let content = try String(contentsOf: file, encoding: .utf8)
            for (idx, rawLine) in content.components(separatedBy: .newlines).enumerated() {
                let line = rawLine.components(separatedBy: "//").first ?? rawLine
                let fullRange = NSRange(line.startIndex..<line.endIndex, in: line)
                guard triggerRegex.firstMatch(in: line, range: fullRange) != nil else { continue }
                let stripped = tokenStripRegex.stringByReplacingMatches(in: line, range: fullRange, withTemplate: "")
                let strippedRange = NSRange(stripped.startIndex..<stripped.endIndex, in: stripped)
                if numberRegex.firstMatch(in: stripped, range: strippedRange) != nil {
                    violations.append("\(folder)/\(file.lastPathComponent):\(idx + 1): \(rawLine.trimmingCharacters(in: .whitespaces))")
                }
            }
        }
    }

    #expect(totalFilesChecked >= 20)
    #expect(violations.isEmpty, "Found hand-rolled style magic numbers:\n\(violations.joined(separator: "\n"))")
}

@Test func clavigerHasZeroBareBorderlessIconOnlyButtonsOutsideIconComponents() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let clavigerDir = thisFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Claviger")

    let files = try FileManager.default.contentsOfDirectory(at: clavigerDir, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "swift" }
        .filter { $0.lastPathComponent != "ClavigerIconComponents.swift" }
        .sorted { $0.lastPathComponent < $1.lastPathComponent }

    var violations = [String]()
    for file in files {
        let lines = try String(contentsOf: file, encoding: .utf8).components(separatedBy: .newlines)
        for index in lines.indices {
            let line = lines[index]
            guard line.contains(".buttonStyle(.borderless)") else { continue }
            let windowStart = max(0, index - 3)
            let windowEnd = min(lines.count - 1, index + 3)
            let nearby = lines[windowStart...windowEnd].joined(separator: "\n")
            if nearby.contains(".labelStyle(.iconOnly)") {
                violations.append("\(file.lastPathComponent):\(index + 1): bare .buttonStyle(.borderless) + .labelStyle(.iconOnly)")
            }
        }
    }

    #expect(violations.isEmpty, "Migrate bare borderless icon-only buttons to ClavigerIconButton or .clavigerIconAction():\n\(violations.joined(separator: "\n"))")
}
