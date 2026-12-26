using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Claviger.WinUI.Interop;

namespace Claviger.WinUI.State;

public sealed partial class ClavigerVaultStore
{
    private long _sessionEpoch;

    public long InvalidateSession() => Interlocked.Increment(ref _sessionEpoch);

    public async Task InitializeAsync(string? route, string? theme, string? locale, string? fixture)
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        IsBusy = true;
        try
        {
            var snap = await _kernel.OpenAsync(locale);
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
            ApplySnapshot(snap);
            if (!string.IsNullOrWhiteSpace(theme))
            {
                await _kernel.DispatchAsync(new JsonObject
                {
                    ["op"] = "settings_set",
                    ["settings"] = new JsonObject { ["theme_preference"] = theme },
                });
                ThemePreference = theme;
                ThemeRequested?.Invoke(theme);
            }
#if CLAVIGER_FIXTURE
            if (!string.IsNullOrWhiteSpace(fixture))
            {
                var cmd = new JsonObject { ["op"] = "set_fixture", ["mode"] = fixture };
                if (!string.IsNullOrWhiteSpace(route)) cmd["route"] = route;
                var res = await _kernel.DispatchAsync(cmd);
                if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
                if (res["snapshot"] is JsonObject fsnap) ApplySnapshot(fsnap);
            }
            else if (!string.IsNullOrWhiteSpace(route))
            {
                await NavigateAsync(route);
            }
#else
            if (!string.IsNullOrWhiteSpace(route) && !IsLocked)
            {
                await NavigateAsync(route);
            }
#endif
            await RefreshTotpAsync();
            await GenerateCurrentModeAsync();
        }
        catch (Exception ex)
        {
            ShowNotice(ex.Message, isError: true);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task SignInRemoteAsync(string server, string email, string password, string otp, bool rememberOffline)
    {
        if (IsBusy) return;
        long epoch = Interlocked.Read(ref _sessionEpoch);
        IsBusy = true;
        try
        {
            var res = await _kernel.DispatchAsync(new JsonObject
            {
                ["op"] = "open_remote",
                ["server"] = server.Trim(),
                ["email"] = email.Trim(),
                ["password"] = password,
                ["otp"] = otp.Trim(),
            });
            if (epoch != Interlocked.Read(ref _sessionEpoch))
            {
                await ForceKernelLockQuietAsync();
                return;
            }
            if (res["ok"]?.GetValue<bool>() != true)
            {
                ShowNotice(res["error"]?.GetValue<string>() ?? "Sign-in was rejected.", isError: true);
                return;
            }
            if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
            string notice = "Vault unlocked.";
            bool isWarn = false;
            if (rememberOffline)
            {
                var (saved, err) = await SealOfflineCacheAsync(server.Trim(), email.Trim());
                if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
                if (!saved)
                {
                    notice = $"Vault unlocked, but offline cache could not be saved: {err}";
                    isWarn = true;
                }
            }
            ShowNotice(notice, isError: isWarn);
            await RefreshTotpAsync();
        }
        catch (Exception ex)
        {
            ShowNotice($"Sign-in error: {ex.Message}", isError: true);
        }
        finally { IsBusy = false; }
    }

    public async Task UnlockOfflineAsync(string server, string email, string password)
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            await UnlockOfflineCoreAsync(server, email, password);
        }
        finally { IsBusy = false; }
    }

    private async Task UnlockOfflineCoreAsync(string server, string email, string password)
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        try
        {
            var idRes = await _kernel.DispatchAsync(new JsonObject { ["op"] = "cache_id", ["server"] = server, ["email"] = email });
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
            string? cacheId = idRes["cache_id"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(cacheId)) { ShowNotice("Enter valid server and email.", isError: true); return; }
            var loaded = _dpapi.TryLoad(cacheId);
            if (loaded.Status == CacheLoadStatus.Missing)
            {
                ShowNotice("No offline cache found on this device.", isError: true);
                return;
            }
            if (loaded.Status != CacheLoadStatus.Ok || loaded.Key32 is null || loaded.Envelope is null)
            {
                ShowNotice(loaded.Error ?? "Offline cache is corrupted.", isError: true);
                return;
            }
            try
            {
                if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
                var res = await _kernel.DispatchAsync(new JsonObject
                {
                    ["op"] = "unlock_offline",
                    ["server"] = server,
                    ["email"] = email,
                    ["password"] = password,
                    ["key_b64"] = Convert.ToBase64String(loaded.Key32),
                    ["envelope_b64"] = Convert.ToBase64String(loaded.Envelope),
                });
                if (epoch != Interlocked.Read(ref _sessionEpoch))
                {
                    await ForceKernelLockQuietAsync();
                    return;
                }
                if (res["ok"]?.GetValue<bool>() != true)
                {
                    ShowNotice(res["error"]?.GetValue<string>() ?? "Offline unlock failed.", isError: true);
                    return;
                }
                if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
                ShowNotice("Offline cache unlocked.");
                await RefreshTotpAsync();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(loaded.Key32);
            }
        }
        catch (Exception ex)
        {
            ShowNotice($"Offline unlock error: {ex.Message}", isError: true);
        }
    }

    public async Task UnlockWithHelloAsync(string server, string email, string password)
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            long epoch = Interlocked.Read(ref _sessionEpoch);
            if (!BiometricUnlockEnabled) { ShowNotice("Windows Hello unlock is disabled in Settings.", isError: true); return; }
            if (string.IsNullOrEmpty(password)) { ShowNotice("Enter your master password to decrypt the offline cache after Windows Hello verification.", isError: true); return; }
            if (!await _hello.IsAvailableAsync()) { ShowNotice("Windows Hello is unavailable on this device.", isError: true); return; }
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
            var (verified, error) = await _hello.VerifyForWindowAsync(OwnerHwnd, "Unlock Claviger vault");
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
            if (!verified)
            {
                ShowNotice(error ?? "Windows Hello verification failed.", isError: true);
                return;
            }
            await UnlockOfflineCoreAsync(server, email, password);
        }
        catch (Exception ex)
        {
            ShowNotice($"Windows Hello error: {ex.Message}", isError: true);
        }
        finally { IsBusy = false; }
    }

    private async Task<(bool Ok, string? Error)> SealOfflineCacheAsync(string server, string email)
    {
        try
        {
            var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "seal_cache", ["server"] = server, ["email"] = email });
            if (res["ok"]?.GetValue<bool>() != true)
                return (false, res["error"]?.GetValue<string>() ?? "kernel rejected seal_cache");
            string? cacheId = res["cache_id"]?.GetValue<string>();
            string? keyB64 = res["key_b64"]?.GetValue<string>();
            string? envB64 = res["envelope_b64"]?.GetValue<string>();
            if (cacheId is null || keyB64 is null || envB64 is null)
                return (false, "missing offline cache payload");
            byte[] key = Convert.FromBase64String(keyB64);
            try { _dpapi.Save(cacheId, key, Convert.FromBase64String(envB64)); return (true, null); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    private async Task ForceKernelLockQuietAsync()
    {
        try { await _kernel.DispatchAsync(new JsonObject { ["op"] = "lock" }); } catch { }
    }

    public async Task LockAsync()
    {
        InvalidateSession();
        RevealedSecret = "";
        IsSecretRevealed = false;
        GeneratedValue = "";
        GeneratedEntropyBits = 0;
        SearchQuery = "";
        TypeFilter = 0;
        FolderFilter = 0;
        SelectedItem = null;
        CanImport = false;
        SetSelectedItems([]);
        ClearTotpState();
        try
        {
            var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "lock" });
            if (res["snapshot"] is JsonObject snap)
            {
                ApplySnapshot(snap);
            }
            else
            {
                IsLocked = true;
                Route = "locked";
                Items.Clear();
                if (res["ok"]?.GetValue<bool>() != true)
                    ShowNotice(res["error"]?.GetValue<string>() ?? "Vault locked locally (kernel lock returned error).", isError: true);
            }
        }
        catch (Exception ex)
        {
            IsLocked = true;
            Route = "locked";
            Items.Clear();
            ShowNotice($"Vault locked locally ({ex.Message}).", isError: true);
        }
        finally
        {
            ClearClipboardIfOwned();
            SessionCleared?.Invoke();
        }
    }

    public async Task SyncAsync()
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        IsBusy = true;
        try
        {
            var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "sync" });
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
            if (res["ok"]?.GetValue<bool>() != true)
            {
                ShowNotice(res["error"]?.GetValue<string>() ?? "Sync failed.", isError: true);
                return;
            }
            if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
            ShowNotice("Vault synced.");
        }
        finally { IsBusy = false; }
    }

    public async Task NavigateAsync(string route)
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "set_route", ["route"] = route });
        if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
        if (res["ok"]?.GetValue<bool>() != true)
        {
            ShowNotice(res["error"]?.GetValue<string>() ?? "Navigation failed.", isError: true);
            return;
        }
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        if (route is "item-detail" or "vault") await RefreshTotpAsync();
        else if (route == "generator" && string.IsNullOrEmpty(GeneratedValue)) await GenerateCurrentModeAsync();
    }

    public async Task SearchAsync(string query)
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        SearchQuery = query;
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "search", ["query"] = query });
        if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
    }

    public async Task SetFilterAsync(int typeFilter, int folderFilter = 0, int folderIndex = 0)
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        TypeFilter = typeFilter;
        FolderFilter = folderFilter;
        var res = await _kernel.DispatchAsync(new JsonObject
        {
            ["op"] = "filter",
            ["type_filter"] = typeFilter,
            ["folder_filter"] = folderFilter,
            ["folder_index"] = folderIndex,
        });
        if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
    }

    public async Task<bool> SelectItemAsync(VaultItemSummary? item, bool openDetail = false)
    {
        if (item is null) return false;
        long epoch = Interlocked.Read(ref _sessionEpoch);
        RevealedSecret = "";
        IsSecretRevealed = false;
        ClearTotpState();
        var res = await _kernel.DispatchAsync(new JsonObject
        {
            ["op"] = "select_item",
            ["index"] = item.Index,
            ["open_detail"] = openDetail,
        });
        if (epoch != Interlocked.Read(ref _sessionEpoch)) return false;
        if (res["ok"]?.GetValue<bool>() != true)
        {
            ShowNotice(res["error"]?.GetValue<string>() ?? "Unable to select item.", isError: true);
            return false;
        }
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        await RefreshTotpAsync();
        return true;
    }

    public async Task ToggleRevealSecretAsync()
    {
        if (IsSecretRevealed) { RevealedSecret = ""; IsSecretRevealed = false; return; }
        if (SelectedItem is null) return;
        int targetIdx = SelectedItem.Index;
        long epoch = Interlocked.Read(ref _sessionEpoch);
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "reveal_field", ["index"] = targetIdx, ["field"] = "password" });
        if (epoch != Interlocked.Read(ref _sessionEpoch) || IsLocked || SelectedItem?.Index != targetIdx) return;
        if (res["ok"]?.GetValue<bool>() == true)
        {
            RevealedSecret = res["value"]?.GetValue<string>() ?? "";
            IsSecretRevealed = true;
        }
        else
        {
            ShowNotice(res["error"]?.GetValue<string>() ?? "Unable to reveal password.", isError: true);
        }
    }

    public async Task RefreshTotpAsync()
    {
        if (IsLocked || SelectedItem is null || !SelectedItem.HasTotp)
        {
            ClearTotpState();
            return;
        }
        int targetIdx = SelectedItem.Index;
        long epoch = Interlocked.Read(ref _sessionEpoch);
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "totp_code", ["index"] = targetIdx });
        if (epoch != Interlocked.Read(ref _sessionEpoch) || IsLocked || SelectedItem?.Index != targetIdx) return;
        if (res["ok"]?.GetValue<bool>() == true && res["code"]?.GetValue<string>() is string code && !string.IsNullOrWhiteSpace(code))
        {
            TotpCode = code;
            TotpPeriodSeconds = Math.Max(15, res["period_seconds"]?.GetValue<int>() ?? 30);
            TotpRemainingSeconds = Math.Clamp(res["remaining_seconds"]?.GetValue<int>() ?? 0, 0, TotpPeriodSeconds);
            TotpProgress = (double)TotpRemainingSeconds / TotpPeriodSeconds;
        }
        else
        {
            ClearTotpState();
        }
    }

    public async Task<bool> BulkMoveFolderAsync(IReadOnlyList<string> rawIds, string? folderId)
    {
        if (IsLocked || IsBusy) return false;
        var ids = BulkSelectionHelper.NormalizeIds(rawIds);
        if (ids.Count == 0) return false;

        long epoch = Interlocked.Read(ref _sessionEpoch);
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
            var res = await _kernel.DispatchAsync(cmd);
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return false;
            if (res["ok"]?.GetValue<bool>() != true)
            {
                ShowNotice(res["error"]?.GetValue<string>() ?? "Bulk move failed.", isError: true);
                return false;
            }
            if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
            var result = BulkMoveResult.FromJson(res["result"] as JsonObject);
            if (result.SkippedCount == 0 && result.FailedCount == 0)
            {
                ShowNotice(Localizer.Format("bulk_moved_result_fmt", "Moved %d items", result.MovedCount));
            }
            else
            {
                ShowNotice(
                    Localizer.Format(
                        "bulk_moved_partial_fmt",
                        "Moved %d items (%d skipped, %d failed)",
                        result.MovedCount,
                        result.SkippedCount,
                        result.FailedCount),
                    isError: result.FailedCount > 0 && result.MovedCount == 0);
            }
            return true;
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
