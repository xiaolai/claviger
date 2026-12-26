using System.Text.Json.Nodes;
using Claviger.WinUI.State;
using Xunit;

namespace Claviger.WinUI.Tests;

public sealed class ImportAndBulkTests
{
    [Fact]
    public void ParsesOnePifImportPreviewWithWarnings()
    {
        var json = JsonNode.Parse("""
        {
          "ok": true,
          "preview": {
            "format": "1pif",
            "folderCount": 2,
            "counts": {
              "total": 4,
              "login": 2,
              "note": 1,
              "card": 1,
              "identity": 0,
              "sshKey": 0
            },
            "duplicateCount": 1,
            "skippedCount": 2,
            "warnings": [
              { "line": 3, "code": "skipped_trashed_item", "message": "Skipped trashed 1Password item." },
              { "line": 7, "code": "unmapped_type", "message": "Unsupported 1Password record type." },
              { "code": "unsupported_attachment", "message": "" }
            ]
          }
        }
        """)!.AsObject();

        var preview = ImportPreviewResult.FromJson(json);

        Assert.Equal("1pif", preview.Format);
        Assert.Equal(2, preview.FolderCount);
        Assert.Equal(4, preview.Total);
        Assert.Equal(2, preview.Login);
        Assert.Equal(1, preview.Note);
        Assert.Equal(1, preview.Card);
        Assert.Equal(0, preview.Identity);
        Assert.Equal(0, preview.SshKey);
        Assert.Equal(1, preview.DuplicateCount);
        Assert.Equal(2, preview.SkippedCount);
        Assert.Equal(3, preview.TotalWarningCount);
        Assert.Equal(3, preview.Warnings.Count);
        Assert.Equal("#3 · Skipped trashed 1Password item.", preview.Warnings[0].DisplayText);
        Assert.Equal("#7 · Unsupported 1Password record type.", preview.Warnings[1].DisplayText);
        Assert.Equal("unsupported_attachment", preview.Warnings[2].DisplayText);
    }

    [Fact]
    public void ImportPreviewCapsDisplayedWarningsAndHandlesMissingFields()
    {
        var warnings = new JsonArray();
        for (int i = 1; i <= 125; i++)
        {
            warnings.Add(new JsonObject
            {
                ["line"] = i,
                ["code"] = "malformed_1pif_line",
                ["message"] = $"Bad JSON at line {i}",
            });
        }

        var preview = ImportPreviewResult.FromJson(new JsonObject
        {
            ["format"] = "1pif",
            ["warnings"] = warnings,
        });

        Assert.Equal(125, preview.TotalWarningCount);
        Assert.Equal(ImportPreviewResult.MaxDisplayedWarnings, preview.Warnings.Count);
        Assert.Equal(0, preview.Total);
    }

    [Fact]
    public void ParsesBulkMoveResultAndImportCommitSummary()
    {
        var bulk = BulkMoveResult.FromJson(JsonNode.Parse("""
        {
          "ok": true,
          "moved_count": 2,
          "skipped_count": 1,
          "failed_count": 0,
          "moved_ids": ["id-a", "id-b"],
          "skipped_ids": ["id-c"],
          "failed": []
        }
        """)!.AsObject());

        Assert.True(bulk.Ok);
        Assert.Equal(2, bulk.MovedCount);
        Assert.Equal(1, bulk.SkippedCount);
        Assert.Equal(0, bulk.FailedCount);
        Assert.Equal(new[] { "id-a", "id-b" }, bulk.MovedIds);
        Assert.Equal(new[] { "id-c" }, bulk.SkippedIds);

        var summary = ImportCommitSummary.FromJson(JsonNode.Parse("""
        {
          "importedCount": 5,
          "foldersAdded": 2,
          "duplicatesSkipped": 1
        }
        """)!.AsObject());

        Assert.Equal(5, summary.ImportedCount);
        Assert.Equal(2, summary.FoldersAdded);
        Assert.Equal(1, summary.DuplicatesSkipped);
    }

    [Fact]
    public void BulkSelectionHelperNormalizesAndRoundTripsIds()
    {
        var raw = new[] { " item-1 ", "", null, "item-2", "item-1", "   ", "item-3" };
        var normalized = BulkSelectionHelper.NormalizeIds(raw);
        Assert.Equal(new[] { "item-1", "item-2", "item-3" }, normalized);

        string payload = BulkSelectionHelper.SerializeIds(raw);
        Assert.Equal(normalized, BulkSelectionHelper.DeserializeIds(payload));
        Assert.Empty(BulkSelectionHelper.DeserializeIds("not-json"));
        Assert.Empty(BulkSelectionHelper.DeserializeIds(""));

        // Session-scoped drag payloads reject cross-session drops and bare arrays.
        string sessionScoped = BulkSelectionHelper.SerializeIdsForSession(raw, "sess-1");
        Assert.Equal(normalized, BulkSelectionHelper.DeserializeIdsForSession(sessionScoped, "sess-1"));
        Assert.Empty(BulkSelectionHelper.DeserializeIdsForSession(sessionScoped, "sess-2"));
        Assert.Empty(BulkSelectionHelper.DeserializeIdsForSession(payload, "sess-1"));
    }

    [Fact]
    public void BulkMoveResultParsesNeedsSyncAndRepromptFailureFlags()
    {
        var parsed = BulkMoveResult.FromJson(JsonNode.Parse("""
            {
              "ok": false,
              "moved_count": 1,
              "skipped_count": 0,
              "failed_count": 1,
              "needs_sync": true,
              "moved_ids": ["m1"],
              "skipped_ids": [],
              "failed": [{ "id": "p1", "code": "reprompt_required" }]
            }
            """) as JsonObject);
        Assert.False(parsed.Ok);
        Assert.True(parsed.NeedsSync);
        Assert.True(parsed.HasRepromptRequired);
        Assert.Single(parsed.Failed);
        Assert.Equal("reprompt_required", parsed.Failed[0].Code);
        Assert.Equal(1, parsed.MovedCount);
        Assert.Equal(1, parsed.FailedCount);
    }
}
