import Foundation

/// Cross-platform tag parsing and serialization compatible with Vaultwarden/Bitwarden
/// custom field `"Tags"` (type 0, comma-separated, normalized without leading `#`).
public enum VaultTagParser {
    public static let customFieldName = "Tags"

    public static func normalizeTag(_ raw: String) -> String? {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while cleaned.hasPrefix("#") {
            cleaned.removeFirst()
        }
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, cleaned.utf8.count <= 64 else { return nil }
        return cleaned
    }

    public static func parse(_ raw: String) -> [String] {
        var result = [String]()
        var seen = Set<String>()
        let parts = raw.split { $0 == "," || $0 == ";" || $0 == "\n" || $0 == "\r" }
        for part in parts {
            // Also split whitespace-separated `#tag1 #tag2` style values.
            let subparts: [Substring] = part.contains("#")
                ? part.split(whereSeparator: \.isWhitespace)
                : [part]
            for sub in subparts {
                guard let tag = normalizeTag(String(sub)) else { continue }
                let key = tag.lowercased()
                if seen.insert(key).inserted {
                    result.append(tag)
                }
            }
        }
        return result
    }

    public static func serialize(_ tags: [String]) -> String {
        var normalized = [String]()
        var seen = Set<String>()
        for raw in tags {
            guard let tag = normalizeTag(raw) else { continue }
            let key = tag.lowercased()
            if seen.insert(key).inserted {
                normalized.append(tag)
            }
        }
        return normalized.joined(separator: ", ")
    }

    public static func extractTags(from fields: [EditableCustomField]) -> [String] {
        var out = [String]()
        var seen = Set<String>()
        for field in fields where field.type == 0 && isTagsFieldName(field.name) {
            for tag in parse(field.value) {
                let key = tag.lowercased()
                if seen.insert(key).inserted {
                    out.append(tag)
                }
            }
        }
        return out
    }

    public static func nonTagFields(from fields: [EditableCustomField]) -> [EditableCustomField] {
        fields.filter { !(fieldIsTags($0)) }
    }

    public static func mergingTags(_ tags: [String], into fields: [EditableCustomField]) -> [EditableCustomField] {
        var kept = nonTagFields(from: fields)
        let serialized = serialize(tags)
        if !serialized.isEmpty {
            kept.append(EditableCustomField(name: customFieldName, value: serialized, type: 0))
        }
        return kept
    }

    public static func isTagsFieldName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower == "tags" || lower == "tag"
    }

    private static func fieldIsTags(_ field: EditableCustomField) -> Bool {
        field.type == 0 && isTagsFieldName(field.name)
    }
}
