using System.Text.Json.Nodes;
using Claviger.WinUI.Interop;

namespace Claviger.WinUI.State;

public sealed partial class ClavigerVaultStore
{
    public bool LastBulkMoveRequiresReprompt { get; private set; }

    public async Task<bool> BulkMoveFolderAsync(
        IReadOnlyList<string> rawIds,
        string? folderId,
        string? masterPasswordProof = null)
    {
        if (IsLocked || IsBusy) return false;
        var ids = BulkSelectionHelper.NormalizeIds(rawIds);
        if (ids.Count == 0) return false;

        long epoch = Interlocked.Read(ref _sessionEpoch);
        LastBulkMoveRequiresReprompt = false;
        IsBusy = true;
        try
        {
            var idsArray = new JsonArray();
            foreach (var id in ids) idsArray.Add(id);
            var cmd = new JsonObject
            {
                ["op"] = "bulk_move_folder",
                ["ids"] = idsArray,
                ["folder_id"] = string.IsNullOrWhiteSpace(folderId) ? null : JsonValue.Create(folderId.Trim()),
            };
            if (!string.IsNullOrEmpty(masterPasswordProof))
            {
                cmd["password"] = masterPasswordProof;
            }
            var res = await _kernel.DispatchAsync(cmd);
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return false;
            if (res["ok"]?.GetValue<bool>() != true)
            {
                int errCode = res["code"] is JsonValue cv && cv.TryGetValue<int>(out int c) ? c : 0;
                if (errCode == 5) LastBulkMoveRequiresReprompt = true;
                ShowNotice(res["error"]?.GetValue<string>() ?? "Bulk move failed.", isError: true);
                return false;
            }
            // Inspect nested BulkMoveResult BEFORE ApplySnapshot can reset list selection to index 0.
            var result = BulkMoveResult.FromJson(res["result"] as JsonObject);
            LastBulkMoveRequiresReprompt = result.HasRepromptRequired;
            if (result.MovedCount > 0 || result.NeedsSync)
            {
                RevealedSecret = "";
                IsSecretRevealed = false;
                ClearTotpState();
                if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
            }
            string notice = (result.SkippedCount == 0 && result.FailedCount == 0)
                ? Localizer.Format("bulk_moved_result_fmt", "Moved %d items", result.MovedCount)
                : Localizer.Format(
                    "bulk_moved_partial_fmt",
                    "Moved %d items (%d skipped, %d failed)",
                    result.MovedCount,
                    result.SkippedCount,
                    result.FailedCount);
            if (result.NeedsSync)
            {
                notice += " · Sync required to refresh moved items.";
            }
            ShowNotice(notice, isError: result.NeedsSync || (result.FailedCount > 0 && result.MovedCount == 0));
            return result.Ok && !result.NeedsSync;
        }
        catch (Exception ex)
        {
            ShowNotice($"Bulk move error: {ex.Message}", isError: true);
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<ImportPreviewResult?> PreviewImportAsync(string filePath, string format = "auto")
    {
        if (IsLocked || IsBusy || string.IsNullOrWhiteSpace(filePath)) return null;
        long epoch = Interlocked.Read(ref _sessionEpoch);
        IsBusy = true;
        try
        {
            var res = await _kernel.DispatchAsync(new JsonObject
            {
                ["op"] = "import_preview",
                ["file_path"] = filePath,
                ["format"] = string.IsNullOrWhiteSpace(format) ? "auto" : format,
            });
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return null;
            if (res["ok"]?.GetValue<bool>() != true)
            {
                ShowNotice(
                    Localizer.Get(
                        "import_error_unsupported",
                        "Could not recognize the import format. Choose 1Password (.1pux, .1pif), Bitwarden JSON/CSV, Chrome/Edge/Brave CSV, or Apple Passwords CSV."),
                    isError: true);
                return null;
            }
            return ImportPreviewResult.FromJson(res);
        }
        catch (Exception ex)
        {
            ShowNotice(Localizer.Format("import_failed", "Import failed: %s", ex.Message), isError: true);
            return null;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<bool> CommitImportAsync(string filePath, string format = "auto", bool skipDuplicates = true)
    {
        if (IsLocked || IsBusy || string.IsNullOrWhiteSpace(filePath)) return false;
        long epoch = Interlocked.Read(ref _sessionEpoch);
        IsBusy = true;
        try
        {
            ShowNotice(Localizer.Get("import_in_progress", "Importing…"));
            var res = await _kernel.DispatchAsync(new JsonObject
            {
                ["op"] = "import_commit",
                ["file_path"] = filePath,
                ["format"] = string.IsNullOrWhiteSpace(format) ? "auto" : format,
                ["skip_duplicates"] = skipDuplicates,
            });
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return false;
            if (res["ok"]?.GetValue<bool>() != true)
            {
                string err = res["error"]?.GetValue<string>() ?? "Unknown error";
                ShowNotice(Localizer.Format("import_failed", "Import failed: %s", err), isError: true);
                return false;
            }
            // Clear any revealed secret and TOTP state before ApplySnapshot shifts selection.
            RevealedSecret = "";
            IsSecretRevealed = false;
            ClearTotpState();
            if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
            var summary = ImportCommitSummary.FromJson(res["summary"] as JsonObject);
            ShowNotice(Localizer.Format(
                "import_done_fmt",
                "Imported %d items, %d folders (%d skipped).",
                summary.ImportedCount,
                summary.FoldersAdded,
                summary.DuplicatesSkipped));
            return true;
        }
        catch (Exception ex)
        {
            ShowNotice(Localizer.Format("import_failed", "Import failed: %s", ex.Message), isError: true);
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }
}
