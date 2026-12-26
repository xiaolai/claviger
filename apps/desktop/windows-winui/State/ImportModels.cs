using System.Text.Json;
using System.Text.Json.Nodes;

namespace Claviger.WinUI.State;

public sealed class ImportWarningItem
{
    public int? Line { get; init; }
    public string Code { get; init; } = "";
    public string Message { get; init; } = "";

    public string DisplayText
    {
        get
        {
            string body = !string.IsNullOrWhiteSpace(Message) ? Message : Code;
            return Line.HasValue && Line.Value > 0 ? $"#{Line.Value} · {body}" : body;
        }
    }
}

public sealed class ImportPreviewResult
{
    public const int MaxDisplayedWarnings = 100;

    public string Format { get; init; } = "auto";
    public int FolderCount { get; init; }
    public int Total { get; init; }
    public int Login { get; init; }
    public int Note { get; init; }
    public int Card { get; init; }
    public int Identity { get; init; }
    public int SshKey { get; init; }
    public int DuplicateCount { get; init; }
    public int SkippedCount { get; init; }
    public IReadOnlyList<ImportWarningItem> Warnings { get; init; } = [];
    public int TotalWarningCount { get; init; }

    public static ImportPreviewResult FromJson(JsonObject json)
    {
        var src = json["preview"] as JsonObject ?? json;
        var counts = src["counts"] as JsonObject;
        var warnings = new List<ImportWarningItem>();
        int totalWarnings = 0;

        if (src["warnings"] is JsonArray warr)
        {
            totalWarnings = warr.Count;
            foreach (var node in warr)
            {
                if (warnings.Count >= MaxDisplayedWarnings) break;
                if (node is not JsonObject wo) continue;
                int? line = null;
                if (wo["line"] is JsonValue lv && lv.TryGetValue<int>(out int parsedLine) && parsedLine > 0)
                {
                    line = parsedLine;
                }
                string code = ReadString(wo["code"]);
                string message = ReadString(wo["message"]);
                if (string.IsNullOrWhiteSpace(code) && string.IsNullOrWhiteSpace(message)) continue;
                warnings.Add(new ImportWarningItem
                {
                    Line = line,
                    Code = code,
                    Message = message,
                });
            }
        }

        return new ImportPreviewResult
        {
            Format = string.IsNullOrWhiteSpace(ReadString(src["format"])) ? "auto" : ReadString(src["format"]),
            FolderCount = ReadInt(src["folderCount"]),
            Total = ReadInt(counts?["total"]),
            Login = ReadInt(counts?["login"]),
            Note = ReadInt(counts?["note"]),
            Card = ReadInt(counts?["card"]),
            Identity = ReadInt(counts?["identity"]),
            SshKey = ReadInt(counts?["sshKey"]),
            DuplicateCount = ReadInt(src["duplicateCount"]),
            SkippedCount = ReadInt(src["skippedCount"]),
            Warnings = warnings,
            TotalWarningCount = Math.Max(totalWarnings, warnings.Count),
        };
    }

    private static int ReadInt(JsonNode? node)
    {
        if (node is JsonValue v)
        {
            if (v.TryGetValue<int>(out int i)) return i;
            if (v.TryGetValue<long>(out long l)) return (int)Math.Clamp(l, int.MinValue, int.MaxValue);
        }
        return 0;
    }

    private static string ReadString(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<string>(out string? s) ? (s ?? "") : "";
}

public sealed class ImportCommitSummary
{
    public int ImportedCount { get; init; }
    public int FoldersAdded { get; init; }
    public int DuplicatesSkipped { get; init; }

    public static ImportCommitSummary FromJson(JsonObject? json)
    {
        if (json is null) return new ImportCommitSummary();
        return new ImportCommitSummary
        {
            ImportedCount = ReadInt(json["importedCount"]),
            FoldersAdded = ReadInt(json["foldersAdded"]),
            DuplicatesSkipped = ReadInt(json["duplicatesSkipped"]),
        };
    }

    private static int ReadInt(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<int>(out int i) ? i : 0;
}

public sealed record BulkMoveFailure(string Id, string Code);

public sealed class BulkMoveResult
{
    public bool Ok { get; init; }
    public int MovedCount { get; init; }
    public int SkippedCount { get; init; }
    public int FailedCount { get; init; }
    public bool NeedsSync { get; init; }
    public IReadOnlyList<string> MovedIds { get; init; } = [];
    public IReadOnlyList<string> SkippedIds { get; init; } = [];
    public IReadOnlyList<BulkMoveFailure> Failed { get; init; } = [];
    public bool HasRepromptRequired =>
        Failed.Any(f => string.Equals(f.Code, "reprompt_required", StringComparison.Ordinal));

    public static BulkMoveResult FromJson(JsonObject? json)
    {
        if (json is null) return new BulkMoveResult();
        var moved = ReadStringArray(json["moved_ids"]);
        var skipped = ReadStringArray(json["skipped_ids"]);
        var failed = new List<BulkMoveFailure>();
        if (json["failed"] is JsonArray farr)
        {
            foreach (var el in farr)
            {
                if (el is not JsonObject fo) continue;
                string fid = fo["id"] is JsonValue idv && idv.TryGetValue<string>(out string? s) ? (s ?? "") : "";
                string code = fo["code"] is JsonValue cv && cv.TryGetValue<string>(out string? c) ? (c ?? "") : "";
                if (!string.IsNullOrWhiteSpace(code)) failed.Add(new BulkMoveFailure(fid, code));
            }
        }
        return new BulkMoveResult
        {
            Ok = json["ok"] is JsonValue ov && ov.TryGetValue<bool>(out bool b) && b,
            MovedCount = ReadInt(json["moved_count"]),
            SkippedCount = ReadInt(json["skipped_count"]),
            FailedCount = ReadInt(json["failed_count"]),
            NeedsSync = json["needs_sync"] is JsonValue nv && nv.TryGetValue<bool>(out bool nb) && nb,
            MovedIds = moved,
            SkippedIds = skipped,
            Failed = failed,
        };
    }

    private static int ReadInt(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<int>(out int i) ? i : 0;

    private static IReadOnlyList<string> ReadStringArray(JsonNode? node)
    {
        if (node is not JsonArray arr) return [];
        var list = new List<string>(arr.Count);
        foreach (var el in arr)
        {
            if (el is JsonValue v && v.TryGetValue<string>(out string? s) && !string.IsNullOrWhiteSpace(s))
            {
                list.Add(s);
            }
        }
        return list;
    }
}

public static class BulkSelectionHelper
{
    public const string DragCipherIdsFormat = "application/x-claviger-cipher-ids";

    public static IReadOnlyList<string> NormalizeIds(IEnumerable<string?> rawIds)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<string>();
        foreach (var raw in rawIds)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string trimmed = raw.Trim();
            if (seen.Add(trimmed)) result.Add(trimmed);
        }
        return result;
    }

    public static string SerializeIds(IEnumerable<string?> rawIds) =>
        JsonSerializer.Serialize(NormalizeIds(rawIds));

    public static string SerializeIdsForSession(IEnumerable<string?> rawIds, string sessionToken) =>
        JsonSerializer.Serialize(new { session = sessionToken, ids = NormalizeIds(rawIds) });

    public static IReadOnlyList<string> DeserializeIds(string? payload)
    {
        if (string.IsNullOrWhiteSpace(payload)) return [];
        try
        {
            var parsed = JsonSerializer.Deserialize<List<string>>(payload);
            return parsed is null ? [] : NormalizeIds(parsed);
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public static IReadOnlyList<string> DeserializeIdsForSession(string? payload, string expectedSession)
    {
        if (string.IsNullOrWhiteSpace(payload) || string.IsNullOrWhiteSpace(expectedSession)) return [];
        try
        {
            using var doc = JsonDocument.Parse(payload);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return [];
            if (!doc.RootElement.TryGetProperty("session", out var sess) ||
                sess.ValueKind != JsonValueKind.String ||
                !string.Equals(sess.GetString(), expectedSession, StringComparison.Ordinal))
            {
                return [];
            }
            if (!doc.RootElement.TryGetProperty("ids", out var idsEl) || idsEl.ValueKind != JsonValueKind.Array)
            {
                return [];
            }
            var items = new List<string>();
            foreach (var el in idsEl.EnumerateArray())
            {
                if (el.ValueKind == JsonValueKind.String) items.Add(el.GetString() ?? "");
            }
            return NormalizeIds(items);
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
