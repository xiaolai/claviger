using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Windows.ApplicationModel.DataTransfer;

namespace Claviger.WinUI.State;

public sealed partial class ClavigerVaultStore
{
    private readonly object _clipLock = new();
    private byte[]? _ownedSecretSha256;
    private long _ownedSecretSeq;

    public async Task<bool> CopyFieldAsync(string field) =>
        SelectedItem is not null && await CopyFieldForItemAsync(SelectedItem.Index, field);

    public async Task<bool> CopyFieldForItemAsync(int itemIndex, string field)
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        string? value = null;
        if (field == "totp")
        {
            var totpRes = await _kernel.DispatchAsync(new JsonObject { ["op"] = "totp_code", ["index"] = itemIndex });
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return false;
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
            if (epoch != Interlocked.Read(ref _sessionEpoch)) return false;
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
        bool isSecret = field != "username" && field != "uri";
        bool copied = await CopyProtectedAsync(value, isSecret);
        if (!copied)
        {
            ShowNotice("Windows rejected the clipboard write.", isError: true);
            return false;
        }
        if (isSecret && ClipboardClearSeconds > 0)
            ShowNotice($"Copied to clipboard (clears in {ClipboardClearSeconds}s if unchanged).");
        else if (field == "username")
            ShowNotice("Username copied.");
        else
            ShowNotice("Copied to clipboard.");
        return true;
    }

    public async Task<bool> CopyProtectedAsync(string text, bool isSecret)
    {
        byte[]? secretHash = null;
        long seq = 0;
        if (isSecret)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(text);
            try { secretHash = SHA256.HashData(utf8); }
            finally { CryptographicOperations.ZeroMemory(utf8); }
        }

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
                if (!Clipboard.SetContentWithOptions(pkg, opts)) return false;
                if (isSecret && secretHash is not null)
                {
                    lock (_clipLock)
                    {
                        if (_ownedSecretSha256 is not null) CryptographicOperations.ZeroMemory(_ownedSecretSha256);
                        _ownedSecretSha256 = secretHash;
                        seq = ++_ownedSecretSeq;
                    }
                }
                return true;
            }
            catch
            {
                if (secretHash is not null) CryptographicOperations.ZeroMemory(secretHash);
                return false;
            }
        }

        bool ok;
        if (UiDispatcher is not null && !UiDispatcher.HasThreadAccess)
        {
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            if (!UiDispatcher.TryEnqueue(() => tcs.TrySetResult(WriteOnUi())))
            {
                if (secretHash is not null) CryptographicOperations.ZeroMemory(secretHash);
                return false;
            }
            ok = await tcs.Task.ConfigureAwait(false);
        }
        else
        {
            ok = WriteOnUi();
        }

        if (ok && isSecret && ClipboardClearSeconds > 0 && seq > 0)
        {
            long targetSeq = seq;
            _ = Task.Delay(TimeSpan.FromSeconds(ClipboardClearSeconds)).ContinueWith(_ => ClearClipboardIfOwned(targetSeq));
        }
        return ok;
    }

    /// <summary>
    /// Verifies actual clipboard content matches the SHA-256 of our last copied secret before
    /// clearing — immune to delayed ContentChanged notifications and subscription failures.
    /// </summary>
    private void ClearClipboardIfOwned(long? targetSeq = null)
    {
        byte[]? expectedHash;
        long activeSeq;
        lock (_clipLock)
        {
            if (_ownedSecretSha256 is null) return;
            if (targetSeq.HasValue && _ownedSecretSeq != targetSeq.Value) return;
            expectedHash = (byte[])_ownedSecretSha256.Clone();
            activeSeq = _ownedSecretSeq;
        }

        async Task VerifyAndClearAsync()
        {
            try
            {
                var content = Clipboard.GetContent();
                if (content is null || !content.Contains(StandardDataFormats.Text)) return;
                string current = await content.GetTextAsync();
                byte[] utf8 = Encoding.UTF8.GetBytes(current);
                byte[] actualHash;
                try { actualHash = SHA256.HashData(utf8); }
                finally { CryptographicOperations.ZeroMemory(utf8); }
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash)) return;
                    Clipboard.Clear();
                    lock (_clipLock)
                    {
                        if (_ownedSecretSeq == activeSeq && _ownedSecretSha256 is not null)
                        {
                            CryptographicOperations.ZeroMemory(_ownedSecretSha256);
                            _ownedSecretSha256 = null;
                        }
                    }
                }
                finally { CryptographicOperations.ZeroMemory(actualHash); }
            }
            catch { }
            finally { CryptographicOperations.ZeroMemory(expectedHash); }
        }

        if (UiDispatcher is not null && !UiDispatcher.HasThreadAccess)
            UiDispatcher.TryEnqueue(() => _ = VerifyAndClearAsync());
        else
            _ = VerifyAndClearAsync();
    }

    public Task GenerateCurrentModeAsync() =>
        PassphraseMode ? GeneratePassphraseAsync() : GeneratePasswordAsync();

    public async Task GeneratePasswordAsync()
    {
        long epoch = Interlocked.Read(ref _sessionEpoch);
        var res = await _kernel.DispatchAsync(new JsonObject
        {
            ["op"] = "generate_password",
            ["length"] = PasswordLength,
            ["uppercase"] = IncludeUppercase,
            ["lowercase"] = IncludeLowercase,
            ["digits"] = IncludeDigits,
            ["symbols"] = IncludeSymbols,
        });
        if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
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
        long epoch = Interlocked.Read(ref _sessionEpoch);
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "generate_passphrase", ["word_count"] = PassphraseWords });
        if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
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
        long epoch = Interlocked.Read(ref _sessionEpoch);
        var res = await _kernel.DispatchAsync(new JsonObject { ["op"] = "resolve_conflict", ["action"] = action });
        if (epoch != Interlocked.Read(ref _sessionEpoch)) return;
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
