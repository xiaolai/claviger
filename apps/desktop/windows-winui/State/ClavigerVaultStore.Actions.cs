using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Windows.ApplicationModel.DataTransfer;

namespace Claviger.WinUI.State;

public sealed partial class ClavigerVaultStore
{
    public async Task InitializeAsync(string? route, string? theme, string? locale, string? fixture)
    {
        IsBusy = true;
        try
        {
            var snap = await _kernel.OpenAsync(locale);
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
            await GeneratePasswordAsync();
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
            if (res["ok"]?.GetValue<bool>() != true)
            {
                ShowNotice(res["error"]?.GetValue<string>() ?? "Sign-in was rejected.", isError: true);
                return;
            }
            if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
            if (rememberOffline) await SealOfflineCacheAsync(server.Trim(), email.Trim());
            ShowNotice("Vault unlocked.");
            await RefreshTotpAsync();
        }
        finally { IsBusy = false; }
    }

    public async Task UnlockOfflineAsync(string server, string email, string password)
    {
        IsBusy = true;
        try
        {
            var idRes = await _kernel.DispatchAsync(new JsonObject { ["op"] = "cache_id", ["server"] = server, ["email"] = email });
            string? cacheId = idRes["cache_id"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(cacheId)) { ShowNotice("Enter valid server and email.", isError: true); return; }
            var blob = _dpapi.TryLoad(cacheId);
            if (blob is null) { ShowNotice("No offline cache found on this device.", isError: true); return; }
            try
            {
                var res = await _kernel.DispatchAsync(new JsonObject
                {
                    ["op"] = "unlock_offline",
                    ["server"] = server,
                    ["email"] = email,
                    ["password"] = password,
                    ["key_b64"] = Convert.ToBase64String(blob.Value.Key32),
                    ["envelope_b64"] = Convert.ToBase64String(blob.Value.Envelope),
                });
                if (res["ok"]?.GetValue<bool>() != true)
                {
                    ShowNotice(res["error"]?.GetValue<string>() ?? "Offline unlock failed.", isError: true);
                    return;
                }
                if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
                ShowNotice("Offline cache unlocked.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob.Value.Key32);
            }
        }
        finally { IsBusy = false; }
    }

    public async Task UnlockWithHelloAsync(string server, string email, string password)
    {
        if (!BiometricUnlockEnabled) { ShowNotice("Windows Hello unlock is disabled in Settings.", isError: true); return; }
        if (!await _hello.IsAvailableAsync()) { ShowNotice("Windows Hello is unavailable on this device.", isError: true); return; }
        if (!await _hello.VerifyAsync("Unlock Claviger vault")) return;
        await UnlockOfflineAsync(server, email, password);
    }

    private async Task SealOfflineCacheAsync(string server, string email)
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "seal_cache", ["server"] = server, ["email"] = email });
        if (res["ok"]?.GetValue<bool>() != true) return;
        string? cacheId = res["cache_id"]?.GetValue<string>();
        string? keyB64 = res["key_b64"]?.GetValue<string>();
        string? envB64 = res["envelope_b64"]?.GetValue<string>();
        if (cacheId is null || keyB64 is null || envB64 is null) return;
        byte[] key = Convert.FromBase64String(keyB64);
        try { _dpapi.Save(cacheId, key, Convert.FromBase64String(envB64)); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task LockAsync()
    {
        RevealedSecret = "";
        IsSecretRevealed = false;
        TotpCode = "— — —  — — —";
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "lock" });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        ClearClipboardNow();
    }

    public async Task SyncAsync()
    {
        IsBusy = true;
        try
        {
            var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "sync" });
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
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "set_route", ["route"] = route });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        if (route is "item-detail" or "vault") await RefreshTotpAsync();
    }

    public async Task SearchAsync(string query)
    {
        SearchQuery = query;
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "search", ["query"] = query });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
    }

    public async Task SetFilterAsync(int typeFilter, int folderFilter = 0, int folderIndex = 0)
    {
        TypeFilter = typeFilter;
        var res = await _kernel.DispatchAsync(new JsonObject
        {
            ["op"] = "filter",
            ["type_filter"] = typeFilter,
            ["folder_filter"] = folderFilter,
            ["folder_index"] = folderIndex,
        });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
    }

    public async Task SelectItemAsync(VaultItemSummary? item, bool openDetail = false)
    {
        if (item is null) return;
        RevealedSecret = "";
        IsSecretRevealed = false;
        var res = await _kernel.DispatchAsync(new JsonObject
        {
            ["op"] = "select_item",
            ["index"] = item.Index,
            ["open_detail"] = openDetail,
        });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        await RefreshTotpAsync();
    }

    public async Task ToggleRevealSecretAsync()
    {
        if (IsSecretRevealed) { RevealedSecret = ""; IsSecretRevealed = false; return; }
        if (SelectedItem is null) return;
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "reveal_field", ["index"] = SelectedItem.Index, ["field"] = "password" });
        if (res["ok"]?.GetValue<bool>() == true)
        {
            RevealedSecret = res["value"]?.GetValue<string>() ?? "";
            IsSecretRevealed = true;
        }
    }

    public async Task RefreshTotpAsync()
    {
        if (IsLocked || SelectedItem is null || !SelectedItem.HasTotp)
        {
            TotpCode = "— — —  — — —";
            return;
        }
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "totp_code", ["index"] = SelectedItem.Index });
        if (res["ok"]?.GetValue<bool>() == true)
        {
            TotpCode = res["code"]?.GetValue<string>() ?? "— — —  — — —";
            TotpPeriodSeconds = Math.Max(15, res["period_seconds"]?.GetValue<int>() ?? 30);
            TotpRemainingSeconds = Math.Clamp(res["remaining_seconds"]?.GetValue<int>() ?? 0, 0, TotpPeriodSeconds);
            TotpProgress = (double)TotpRemainingSeconds / TotpPeriodSeconds;
        }
    }

    public async Task CopyFieldAsync(string field)
    {
        if (SelectedItem is null) return;
        string? value = field == "totp" ? (SelectedItem.HasTotp ? TotpCode.Replace(" ", "") : null) : null;
        if (value is null)
        {
            var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "reveal_field", ["index"] = SelectedItem.Index, ["field"] = field });
            if (res["ok"]?.GetValue<bool>() != true) { ShowNotice("Unable to copy field.", isError: true); return; }
            value = res["value"]?.GetValue<string>();
        }
        if (!string.IsNullOrEmpty(value))
        {
            CopyProtected(value, isSecret: field != "username");
            ShowNotice(field == "username" ? "Username copied." : $"Copied to clipboard (clears in {ClipboardClearSeconds}s).");
        }
    }

    public void CopyProtected(string text, bool isSecret)
    {
        Action copyAction = () =>
        {
            var pkg = new DataPackage();
            pkg.SetText(text);
            var opts = new ClipboardContentOptions
            {
                IsAllowedInHistory = !isSecret,
                IsRoamable = !isSecret,
            };
            Clipboard.SetContentWithOptions(pkg, opts);
        };
        if (UiDispatcher is not null && !UiDispatcher.HasThreadAccess) UiDispatcher.TryEnqueue(() => copyAction());
        else copyAction();
        if (isSecret && ClipboardClearSeconds > 0)
        {
            _ = Task.Delay(TimeSpan.FromSeconds(ClipboardClearSeconds)).ContinueWith(_ => ClearClipboardNow());
        }
    }

    private void ClearClipboardNow()
    {
        if (UiDispatcher is not null && !UiDispatcher.HasThreadAccess)
        {
            UiDispatcher.TryEnqueue(() => { try { Clipboard.Clear(); } catch { } });
        }
        else
        {
            try { Clipboard.Clear(); } catch { }
        }
    }

    public async Task GeneratePasswordAsync()
    {
        var res = await _kernel.DispatchAsync(new JsonObject
        {
            ["op"] = "generate_password",
            ["length"] = PasswordLength,
            ["uppercase"] = IncludeUppercase,
            ["lowercase"] = IncludeLowercase,
            ["digits"] = IncludeDigits,
            ["symbols"] = IncludeSymbols,
        });
        if (res["ok"]?.GetValue<bool>() == true)
        {
            GeneratedValue = res["value"]?.GetValue<string>() ?? "";
            GeneratedEntropyBits = res["entropy_bits"]?.GetValue<int>() ?? 0;
        }
    }

    public async Task GeneratePassphraseAsync()
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "generate_passphrase", ["word_count"] = PassphraseWords });
        if (res["ok"]?.GetValue<bool>() == true)
        {
            GeneratedValue = res["value"]?.GetValue<string>() ?? "";
            GeneratedEntropyBits = res["entropy_bits"]?.GetValue<int>() ?? 0;
        }
    }

    public async Task ResolveConflictAsync(string action)
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "resolve_conflict", ["action"] = action });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        ShowNotice($"Conflict resolved ({action}).");
    }

    public async Task UpdateSettingsAsync(JsonObject patch)
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "settings_set", ["settings"] = patch });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        if (patch["theme_preference"]?.GetValue<string>() is string t) ThemeRequested?.Invoke(t);
    }

    public async Task SetLocaleAsync(string locale)
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "set_locale", ["locale"] = locale });
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
    }

    public void SetCaptureProtection(bool enabled)
    {
        CaptureProtectionEnabled = enabled;
        CaptureProtectionChanged?.Invoke(enabled);
    }
}
