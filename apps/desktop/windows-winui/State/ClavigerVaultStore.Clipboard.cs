using System.Text.Json.Nodes;
using Windows.ApplicationModel.DataTransfer;

namespace Claviger.WinUI.State;

public sealed partial class ClavigerVaultStore
{
    private long _clipboardGeneration;
    private long _ownedSecretGeneration = -1;
    private bool _settingClipboard;
    private bool _clipboardSubscribed;

    public void EnsureClipboardTracking()
    {
        if (_clipboardSubscribed) return;
        _clipboardSubscribed = true;
        try { Clipboard.ContentChanged += OnClipboardContentChanged; } catch { }
    }

    private void OnClipboardContentChanged(object? sender, object e)
    {
        if (_settingClipboard) return;
        Interlocked.Increment(ref _clipboardGeneration);
    }

    public async Task<bool> CopyFieldAsync(string field) =>
        SelectedItem is not null && await CopyFieldForItemAsync(SelectedItem.Index, field);

    public async Task<bool> CopyFieldForItemAsync(int itemIndex, string field)
    {
        string? value = null;
        if (field == "totp")
        {
            var totpRes = await _kernel.DispatchAsync(new JsonObject { ["op"] = "totp_code", ["index"] = itemIndex });
            if (totpRes["ok"]?.GetValue<bool>() != true)
            {
                ShowNotice(totpRes["error"]?.GetValue<string>() ?? "No valid TOTP code available.", isError: true);
                return false;
            }
            value = totpRes["code"]?.GetValue<string>()?.Replace(" ", "");
        }
        else
        {
            var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "reveal_field", ["index"] = itemIndex, ["field"] = field });
            if (res["ok"]?.GetValue<bool>() != true)
            {
                ShowNotice(res["error"]?.GetValue<string>() ?? "Unable to copy field.", isError: true);
                return false;
            }
            value = res["value"]?.GetValue<string>();
        }
        if (string.IsNullOrEmpty(value))
        {
            ShowNotice("Nothing to copy.", isError: true);
            return false;
        }
        bool copied = await CopyProtectedAsync(value, isSecret: field != "username" && field != "uri");
        if (!copied)
        {
            ShowNotice("Windows rejected the clipboard write.", isError: true);
            return false;
        }
        ShowNotice(field == "username" ? "Username copied." : $"Copied to clipboard (clears in {ClipboardClearSeconds}s).");
        return true;
    }

    public async Task<bool> CopyProtectedAsync(string text, bool isSecret)
    {
        long capturedGen = -1;
        bool WriteOnUi()
        {
            try
            {
                var pkg = new DataPackage();
                pkg.SetText(text);
                var opts = new ClipboardContentOptions
                {
                    IsAllowedInHistory = !isSecret,
                    IsRoamable = !isSecret,
                };
                _settingClipboard = true;
                try
                {
                    if (!Clipboard.SetContentWithOptions(pkg, opts)) return false;
                }
                finally
                {
                    _settingClipboard = false;
                }
                capturedGen = Interlocked.Increment(ref _clipboardGeneration);
                if (isSecret) Interlocked.Exchange(ref _ownedSecretGeneration, capturedGen);
                return true;
            }
            catch
            {
                return false;
            }
        }

        bool ok;
        if (UiDispatcher is not null && !UiDispatcher.HasThreadAccess)
        {
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            if (!UiDispatcher.TryEnqueue(() => tcs.TrySetResult(WriteOnUi()))) return false;
            ok = await tcs.Task.ConfigureAwait(false);
        }
        else
        {
            ok = WriteOnUi();
        }

        if (ok && isSecret && ClipboardClearSeconds > 0 && capturedGen > 0)
        {
            long targetGen = capturedGen;
            _ = Task.Delay(TimeSpan.FromSeconds(ClipboardClearSeconds)).ContinueWith(_ => ClearClipboardIfOwned(targetGen));
        }
        return ok;
    }

    private void ClearClipboardIfOwned(long targetGeneration)
    {
        if (targetGeneration <= 0) return;
        void DoClear()
        {
            if (Interlocked.Read(ref _clipboardGeneration) != targetGeneration) return;
            try
            {
                _settingClipboard = true;
                Clipboard.Clear();
                Interlocked.CompareExchange(ref _ownedSecretGeneration, -1, targetGeneration);
            }
            catch { }
            finally { _settingClipboard = false; }
        }
        if (UiDispatcher is not null && !UiDispatcher.HasThreadAccess) UiDispatcher.TryEnqueue(DoClear);
        else DoClear();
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
        else
        {
            GeneratedValue = "";
            GeneratedEntropyBits = 0;
            ShowNotice(res["error"]?.GetValue<string>() ?? "Password generation failed.", isError: true);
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
        else
        {
            GeneratedValue = "";
            GeneratedEntropyBits = 0;
            ShowNotice(res["error"]?.GetValue<string>() ?? "Passphrase generation failed.", isError: true);
        }
    }

    public async Task ResolveConflictAsync(string action)
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "resolve_conflict", ["action"] = action });
        if (res["ok"]?.GetValue<bool>() != true)
        {
            ShowNotice(res["error"]?.GetValue<string>() ?? "Conflict resolution failed.", isError: true);
            return;
        }
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        ShowNotice($"Conflict resolved ({action}).");
    }

    public async Task UpdateSettingsAsync(JsonObject patch)
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "settings_set", ["settings"] = patch });
        if (res["ok"]?.GetValue<bool>() != true)
        {
            ShowNotice(res["error"]?.GetValue<string>() ?? "Failed updating settings.", isError: true);
            return;
        }
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
        if (patch["theme_preference"]?.GetValue<string>() is string t) ThemeRequested?.Invoke(t);
    }

    public async Task SetLocaleAsync(string locale)
    {
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "set_locale", ["locale"] = locale });
        if (res["ok"]?.GetValue<bool>() != true)
        {
            ShowNotice(res["error"]?.GetValue<string>() ?? "Failed updating language.", isError: true);
            return;
        }
        if (res["snapshot"] is JsonObject snap) ApplySnapshot(snap);
    }

    public void SetCaptureProtection(bool enabled)
    {
        CaptureProtectionEnabled = enabled;
        CaptureProtectionChanged?.Invoke(enabled);
    }
}
