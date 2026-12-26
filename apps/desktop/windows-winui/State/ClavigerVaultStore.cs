using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json.Nodes;
using Claviger.WinUI.Interop;
using CommunityToolkit.Mvvm.ComponentModel;
using Spina.Generated;

namespace Claviger.WinUI.State;

public sealed class VaultItemSummary
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Subtitle { get; set; } = "";
    public string Kind { get; set; } = "login";
    public int Index { get; set; }
    public string Username { get; set; } = "";
    public string Notes { get; set; } = "";
    public string Folder { get; set; } = "";
    public bool HasTotp { get; set; }
    public int PasskeyCount { get; set; }
    public int AttachmentCount { get; set; }
    public bool Favorite { get; set; }

    public string KindGlyph => Kind switch
    {
        "card" => "\uE8C7",
        "note" => "\uE70B",
        "identity" => "\uE77B",
        "ssh_key" => "\uE756",
        _ => "\uE8D7",
    };

    public string BadgeInitial
    {
        get
        {
            string trimmed = Title.Trim();
            if (trimmed.Length == 0) return "C";
            return StringInfo.GetNextTextElement(trimmed, 0).ToUpperInvariant();
        }
    }

    public bool ValueEquals(VaultItemSummary o) =>
        Index == o.Index
        && Id == o.Id
        && Title == o.Title
        && Subtitle == o.Subtitle
        && Kind == o.Kind
        && Username == o.Username
        && Notes == o.Notes
        && Folder == o.Folder
        && HasTotp == o.HasTotp
        && PasskeyCount == o.PasskeyCount
        && AttachmentCount == o.AttachmentCount
        && Favorite == o.Favorite;
}

public sealed class ConflictFieldRow
{
    public string Label { get; set; } = "";
    public string LocalValue { get; set; } = "";
    public string RemoteValue { get; set; } = "";
    public bool Changed { get; set; }
}

public sealed class FolderItem
{
    public required int Index { get; init; }
    public required string Id { get; init; }
    public required string Name { get; init; }

    public bool ValueEquals(FolderItem o) =>
        Index == o.Index && Id == o.Id && Name == o.Name;
}

/// <summary>
/// Thin reactive UI store backed exclusively by `KernelClient` (`cabi-bytes v1`).
/// Contains zero crypto or policy logic; splits actions into `ClavigerVaultStore.Actions.cs`.
/// </summary>
public sealed partial class ClavigerVaultStore : ObservableObject
{
    private readonly KernelClient _kernel;
    private readonly DpapiCacheService _dpapi;
    private readonly WindowsHelloService _hello;

    public ObservableCollection<VaultItemSummary> Items { get; } = [];
    public ObservableCollection<VaultItemSummary> SelectedItems { get; } = [];
    public ObservableCollection<FolderItem> Folders { get; } = [];
    public ObservableCollection<ConflictFieldRow> ConflictFields { get; } = [];

    [ObservableProperty] private bool _isLocked = true;
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private bool _canImport;
    [ObservableProperty] private string _route = "locked";
    [ObservableProperty] private string _locale = "en-US";
    [ObservableProperty] private string _themePreference = SpinaDefaults.ThemePreference;
    [ObservableProperty] private string _searchQuery = "";
    [ObservableProperty] private int _itemCount;
    [ObservableProperty] private int _typeFilter;
    [ObservableProperty] private int _folderFilter;
    [ObservableProperty] private VaultItemSummary? _selectedItem;
    [ObservableProperty] private string _statusBanner = "";
    [ObservableProperty] private bool _hasStatusBanner;
    [ObservableProperty] private bool _isErrorBanner;
    [ObservableProperty] private string _revealedSecret = "";
    [ObservableProperty] private bool _isSecretRevealed;
    [ObservableProperty] private string _totpCode = TotpPlaceholder;
    [ObservableProperty] private int _totpRemainingSeconds;
    [ObservableProperty] private int _totpPeriodSeconds = (int)SpinaDefaults.TotpPeriodSeconds;
    [ObservableProperty] private double _totpProgress;
    [ObservableProperty] private string _generatedValue = "";
    [ObservableProperty] private int _generatedEntropyBits;
    [ObservableProperty] private int _passwordLength = (int)SpinaDefaults.PasswordDefaultLength;
    [ObservableProperty] private int _passphraseWords = Math.Clamp((int)SpinaDefaults.PassphraseWordCount, 4, 12);
    [ObservableProperty] private bool _includeSymbols = SpinaDefaults.PasswordIncludeSymbols;
    [ObservableProperty] private bool _includeUppercase = true;
    [ObservableProperty] private bool _includeLowercase = true;
    [ObservableProperty] private bool _includeDigits = true;
    [ObservableProperty] private int _autoLockMinutes = (int)SpinaDefaults.AutoLockMinutes;
    [ObservableProperty] private int _clipboardClearSeconds = (int)SpinaDefaults.ClipboardClearSeconds;
    [ObservableProperty] private bool _biometricUnlockEnabled = SpinaDefaults.BiometricUnlockEnabled;
    [ObservableProperty] private bool _pinUnlockEnabled = SpinaDefaults.PinUnlockEnabled;
    [ObservableProperty] private bool _quickAccessEnabled = SpinaDefaults.QuickAccessEnabled;
    [ObservableProperty] private bool _sshAgentEnabled = SpinaDefaults.SshAgentEnabled;
    [ObservableProperty] private bool _compactDensityEnabled = SpinaDefaults.CompactDensityEnabled;
    [ObservableProperty] private bool _captureProtectionEnabled;
    [ObservableProperty] private string _conflictTitle = "";
    [ObservableProperty] private string _conflictLocalRev = "";
    [ObservableProperty] private string _conflictRemoteRev = "";
    [ObservableProperty] private bool _hasConflict;
    [ObservableProperty] private bool _isRtl;
    [ObservableProperty] private bool _canGoBack;

    public const string TotpPlaceholder = "— — —  — — —";

    public bool PassphraseMode { get; set; }
    public int SelectedCount => SelectedItems.Count;
    public bool HasAnySelection => SelectedItems.Count > 0;
    public bool HasMultiSelection => SelectedItems.Count > 1;
    public bool IsVaultEmpty => !IsLocked && ItemCount == 0;
    public bool IsFilterEmpty => !IsLocked && ItemCount > 0 && Items.Count == 0;
    public bool IsFiltered => TypeFilter != 0 || FolderFilter != 0 || !string.IsNullOrWhiteSpace(SearchQuery);
    public string ActiveRouteTitle => Route switch
    {
        "locked" => Localizer.Get("locked_status", "Locked"),
        "item-detail" => SelectedItem?.Title ?? Localizer.Get("select_item_title", "Select a vault item"),
        "generator" => Localizer.Get("generator_title", "Generator"),
        "settings" => Localizer.Get("settings", "Settings"),
        "autofill" => Localizer.Get("quick_access_title", "Quick Access"),
        "sync-conflict" => Localizer.Get("sync_conflict", "Sync Conflict"),
        _ => Localizer.Get("all_items", "All Items"),
    };

    public ClavigerVaultStore(KernelClient kernel, DpapiCacheService dpapi, WindowsHelloService hello)
    {
        _kernel = kernel;
        _dpapi = dpapi;
        _hello = hello;
    }

    public event Action<string>? ThemeRequested;
    public event Action<bool>? CaptureProtectionChanged;
    public event Action? SessionCleared;
    public event Action? LocaleChanged;
    public event Action? FoldersChanged;
    public string DragSessionToken { get; private set; } = Guid.NewGuid().ToString("N");
    public void RotateDragSessionToken() => DragSessionToken = Guid.NewGuid().ToString("N");
    public IntPtr OwnerHwnd { get; set; }
    public Microsoft.UI.Dispatching.DispatcherQueue? UiDispatcher { get; set; }

    private void ApplySnapshot(JsonObject snap)
    {
        if (snap.Count == 0) return;
        IsLocked = snap["locked"]?.GetValue<bool>() ?? true;
        Route = snap["route"]?.GetValue<string>() ?? (IsLocked ? "locked" : "vault");
        CanGoBack = Route is "item-detail" or "generator" or "settings" or "sync-conflict";
        string nextLocale = snap["locale"]?.GetValue<string>() ?? Locale;
        bool localeUpdated = !string.Equals(nextLocale, Locale, StringComparison.OrdinalIgnoreCase);
        Locale = nextLocale;
        Localizer.SetLocale(Locale);
        IsRtl = Locale.StartsWith("ar", StringComparison.OrdinalIgnoreCase) || Locale.StartsWith("he", StringComparison.OrdinalIgnoreCase);
        ItemCount = snap["item_count"]?.GetValue<int>() ?? 0;
        CanImport = snap["can_import"]?.GetValue<bool>() ?? false;
        TotpPeriodSeconds = Math.Max(15, snap["totp_period_seconds"]?.GetValue<int>() ?? 30);

        if (snap["settings"] is JsonObject settings)
        {
            AutoLockMinutes = settings["auto_lock_minutes"]?.GetValue<int>() ?? AutoLockMinutes;
            ClipboardClearSeconds = settings["clipboard_clear_seconds"]?.GetValue<int>() ?? ClipboardClearSeconds;
            BiometricUnlockEnabled = settings["biometric_unlock_enabled"]?.GetValue<bool>() ?? BiometricUnlockEnabled;
            PinUnlockEnabled = settings["pin_unlock_enabled"]?.GetValue<bool>() ?? PinUnlockEnabled;
            QuickAccessEnabled = settings["quick_access_enabled"]?.GetValue<bool>() ?? QuickAccessEnabled;
            SshAgentEnabled = settings["ssh_agent_enabled"]?.GetValue<bool>() ?? SshAgentEnabled;
            CompactDensityEnabled = settings["compact_density_enabled"]?.GetValue<bool>() ?? CompactDensityEnabled;
            ThemePreference = settings["theme_preference"]?.GetValue<string>() ?? ThemePreference;
        }

        var incoming = new List<VaultItemSummary>();
        if (snap["items"] is JsonArray arr)
        {
            foreach (var n in arr)
            {
                if (n is not JsonObject o) continue;
                incoming.Add(new VaultItemSummary
                {
                    Index = o["index"]?.GetValue<int>() ?? 0,
                    Id = o["id"]?.GetValue<string>() ?? "",
                    Title = o["title"]?.GetValue<string>() ?? "",
                    Subtitle = o["subtitle"]?.GetValue<string>() ?? "",
                    Kind = o["kind"]?.GetValue<string>() ?? "login",
                    Username = o["username"]?.GetValue<string>() ?? "",
                    Notes = o["notes"]?.GetValue<string>() ?? "",
                    Folder = o["folder"]?.GetValue<string>() ?? "",
                    HasTotp = o["has_totp"]?.GetValue<bool>() ?? false,
                    PasskeyCount = o["passkey_count"]?.GetValue<int>() ?? 0,
                    AttachmentCount = o["attachment_count"]?.GetValue<int>() ?? 0,
                    Favorite = o["favorite"]?.GetValue<bool>() ?? false,
                });
            }
        }
        bool itemsChanged = incoming.Count != Items.Count;
        if (!itemsChanged)
        {
            for (int i = 0; i < incoming.Count; i++)
            {
                if (!Items[i].ValueEquals(incoming[i]))
                {
                    itemsChanged = true;
                    break;
                }
            }
        }
        if (itemsChanged)
        {
            Items.Clear();
            foreach (var it in incoming) Items.Add(it);
        }

        var incomingFolders = new List<FolderItem>();
        if (snap["folders"] is JsonArray farr)
        {
            foreach (var n in farr)
            {
                if (n is not JsonObject o) continue;
                incomingFolders.Add(new FolderItem
                {
                    Index = o["index"]?.GetValue<int>() ?? 0,
                    Id = o["id"]?.GetValue<string>() ?? "",
                    Name = o["name"]?.GetValue<string>() ?? "",
                });
            }
        }
        bool foldersChanged = incomingFolders.Count != Folders.Count;
        if (!foldersChanged)
        {
            for (int i = 0; i < incomingFolders.Count; i++)
            {
                if (!Folders[i].ValueEquals(incomingFolders[i]))
                {
                    foldersChanged = true;
                    break;
                }
            }
        }
        if (foldersChanged)
        {
            Folders.Clear();
            foreach (var f in incomingFolders) Folders.Add(f);
            FoldersChanged?.Invoke();
        }

        int? selIdx = snap["selected_index"]?.GetValue<int>();
        SelectedItem = selIdx.HasValue ? Items.FirstOrDefault(i => i.Index == selIdx.Value) : null;

        ConflictFields.Clear();
        if (snap["conflict"] is JsonObject conflict)
        {
            HasConflict = true;
            ConflictTitle = conflict["item_title"]?.GetValue<string>() ?? "Conflict";
            ConflictLocalRev = conflict["local_revision"]?.GetValue<string>() ?? "";
            ConflictRemoteRev = conflict["remote_revision"]?.GetValue<string>() ?? "";
            if (conflict["fields"] is JsonArray fields)
            {
                foreach (var fn in fields)
                {
                    if (fn is not JsonObject fo) continue;
                    ConflictFields.Add(new ConflictFieldRow
                    {
                        Label = fo["label"]?.GetValue<string>() ?? "",
                        LocalValue = fo["local"]?.GetValue<string>() ?? "",
                        RemoteValue = fo["remote"]?.GetValue<string>() ?? "",
                        Changed = fo["changed"]?.GetValue<bool>() ?? false,
                    });
                }
            }
        }
        else
        {
            HasConflict = false;
            ConflictTitle = "";
            ConflictLocalRev = "";
            ConflictRemoteRev = "";
        }

        OnPropertyChanged(nameof(IsVaultEmpty));
        OnPropertyChanged(nameof(IsFilterEmpty));
        OnPropertyChanged(nameof(ActiveRouteTitle));
        if (localeUpdated) LocaleChanged?.Invoke();
    }

    public void SetSelectedItems(IReadOnlyList<VaultItemSummary> items)
    {
        SelectedItems.Clear();
        foreach (var item in items)
        {
            SelectedItems.Add(item);
        }
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasAnySelection));
        OnPropertyChanged(nameof(HasMultiSelection));
    }

    public void NotifyCaptureProtectionFailed()
    {
        CaptureProtectionEnabled = false;
        ShowNotice("Screen-capture protection could not be applied on this window.", isError: true);
    }

    private void ClearTotpState()
    {
        TotpCode = TotpPlaceholder;
        TotpRemainingSeconds = 0;
        TotpProgress = 0;
    }

    private void ShowNotice(string message, bool isError = false)
    {
        StatusBanner = message;
        IsErrorBanner = isError;
        HasStatusBanner = !string.IsNullOrWhiteSpace(message);
    }

    public void DismissNotice()
    {
        HasStatusBanner = false;
        StatusBanner = "";
    }
}
