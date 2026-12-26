using System.Text.Json.Nodes;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Claviger.WinUI.Views;

public sealed partial class SettingsPage : UserControl
{
    private ClavigerVaultStore? _store;
    private bool _loading;

    public SettingsPage()
    {
        InitializeComponent();
        SettingsCrumb.ItemsSource = new[] { "Claviger", "Settings" };
    }

    public void Initialize(ClavigerVaultStore store)
    {
        _store = store;
        _store.LocaleChanged += ApplyLocalization;
        _store.PropertyChanged += Store_PropertyChanged;
        _loading = true;
        try
        {
            SelectTagOrCustom(AutoLockCombo, _store.AutoLockMinutes.ToString(), $"{_store.AutoLockMinutes} min (custom)");
            SelectTagOrCustom(ClipboardCombo, _store.ClipboardClearSeconds.ToString(), $"{_store.ClipboardClearSeconds} s (custom)");
            SelectTagOrCustom(ThemeCombo, _store.ThemePreference, $"{_store.ThemePreference} (custom)");
            SelectTagOrCustom(LocaleCombo, _store.Locale, $"{_store.Locale} (custom)");
            HelloSwitch.IsOn = _store.BiometricUnlockEnabled;
            PinSwitch.IsOn = _store.PinUnlockEnabled;
            CaptureSwitch.IsOn = _store.CaptureProtectionEnabled;
            DensitySwitch.IsOn = _store.CompactDensityEnabled;
            QuickAccessSwitch.IsOn = _store.QuickAccessEnabled;
            SshSwitch.IsOn = _store.SshAgentEnabled;
            ApplyLocalization();
        }
        finally
        {
            _loading = false;
        }
    }

    private void ApplyLocalization()
    {
        string appTitle = Localizer.Get("app_title", "Claviger");
        string settingsTitle = Localizer.Get("settings", "Settings");
        SettingsCrumb.ItemsSource = new[] { appTitle, settingsTitle };
        SettingsTitleText.Text = settingsTitle;
        SecurityHeader.Text = Localizer.Get("settings_security", "Security");
        AutoLockCard.Header = Localizer.Get("settings_autolock_header", "Vault auto-lock timeout");
        AutoLockCard.Description = Localizer.Get("settings_autolock_desc", "Lock vault automatically after inactivity (minutes).");
        AutoLockMin5.Content = Localizer.Format("settings_minutes_fmt", "%d minutes", 5);
        AutoLockMin15.Content = Localizer.Format("settings_minutes_fmt", "%d minutes", 15);
        AutoLockMin60.Content = Localizer.Format("settings_minutes_fmt", "%d minutes", 60);
        AutoLockNever.Content = Localizer.Get("settings_never", "Never");
        ClipboardCard.Header = Localizer.Get("settings_clipboard_header", "Clipboard auto-clear");
        ClipboardCard.Description = Localizer.Get("settings_clipboard_desc", "Exclude secrets from Clipboard History & Cloud Sync and clear automatically.");
        ClipSec15.Content = Localizer.Format("settings_seconds_fmt", "%d seconds", 15);
        ClipSec30.Content = Localizer.Format("settings_seconds_fmt", "%d seconds", 30);
        ClipSec60.Content = Localizer.Format("settings_seconds_fmt", "%d seconds", 60);
        ClipSec120.Content = Localizer.Format("settings_seconds_fmt", "%d seconds", 120);
        UnlockExpander.Header = Localizer.Get("settings_unlock_header", "Unlock methods");
        UnlockExpander.Description = Localizer.Get("settings_unlock_desc", "Configure Windows Hello and local PIN unlock backed by DPAPI.");
        HelloCard.Header = Localizer.Get("settings_hello_header", "Windows Hello unlock");
        HelloCard.Description = Localizer.Get("settings_hello_desc", "Require biometric or PIN consent before decrypting offline cache with master password.");
        PinCard.Header = Localizer.Get("settings_pin_header", "Local PIN unlock");
        PinCard.Description = Localizer.Get("settings_pin_desc", "600k PBKDF2-HMAC-SHA256 + AES-256-GCM key wrapping (5-attempt wipe).");
        CaptureCard.Header = Localizer.Get("settings_capture_header", "Screen-capture protection");
        CaptureCard.Description = Localizer.Get("settings_capture_desc", "Apply WDA_EXCLUDEFROMCAPTURE to hide vault windows from screenshots.");
        AppearanceHeader.Text = Localizer.Get("settings_appearance_lang", "Appearance & Language");
        ThemeCard.Header = Localizer.Get("settings_theme_header", "App theme");
        ThemeCard.Description = Localizer.Get("settings_theme_desc", "Follows Windows 11 Light, Dark, and High Contrast themes automatically.");
        ThemeSystem.Content = Localizer.Get("settings_theme_system", "System");
        ThemeLight.Content = Localizer.Get("settings_theme_light", "Light");
        ThemeDark.Content = Localizer.Get("settings_theme_dark", "Dark");
        LanguageCard.Header = Localizer.Get("language_label", "Language");
        LanguageCard.Description = Localizer.Get("settings_lang_desc", "Includes RTL layout mirroring for Arabic and Hebrew.");
        DensityCard.Header = Localizer.Get("settings_density_header", "Compact list density");
        DensityCard.Description = Localizer.Get("settings_density_desc", "Show tighter row spacing on wide desktop monitors.");
        IntegrationsHeader.Text = Localizer.Get("settings_integrations", "Integrations");
        QuickAccessCard.Header = Localizer.Get("settings_quickaccess_header", "Quick Access panel");
        QuickAccessCard.Description = Localizer.Get("settings_quickaccess_desc", "Compact Acrylic lookup window with instant copy and Esc dismiss.");
        SshCard.Header = Localizer.Get("settings_ssh_header", "SSH agent");
        SshCard.Description = Localizer.Get("settings_ssh_desc", "Serve Ed25519 SSH keys from the unlocked vault.");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(HelloSwitch, Localizer.Get("settings_hello_header", "Windows Hello unlock"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(PinSwitch, Localizer.Get("settings_pin_header", "Local PIN unlock"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(CaptureSwitch, Localizer.Get("settings_capture_header", "Screen-capture protection"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(DensitySwitch, Localizer.Get("settings_density_header", "Compact list density"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(QuickAccessSwitch, Localizer.Get("settings_quickaccess_header", "Quick Access panel"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(SshSwitch, Localizer.Get("settings_ssh_header", "SSH agent"));
        DataHeader.Text = Localizer.Get("import_title", "Import Vault Data");
        ImportVaultCard.Header = Localizer.Get("import_vault", "Import Vault Data");
        ImportVaultCard.Description = Localizer.Get(
            "import_subtitle_supported",
            "Supports 1Password (.1pux, .1pif), Bitwarden JSON/CSV, Chrome/Edge/Brave CSV, and Apple Passwords CSV.");
        ImportVaultButton.Content = Localizer.Get("import_vault", "Import Vault Data");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(ImportVaultButton, Localizer.Get("import_vault", "Import Vault Data"));
        bool canImport = _store?.CanImport ?? false;
        ImportVaultCard.IsEnabled = canImport;
        ImportVaultButton.IsEnabled = canImport;
    }

    /// <summary>
    /// Matches stored value by tag; if unlisted, inserts a custom item showing the actual stored
    /// value instead of silently displaying an unrelated default.
    /// </summary>
    private static void SelectTagOrCustom(ComboBox box, string tag, string customLabel)
    {
        foreach (var item in box.Items.OfType<ComboBoxItem>())
        {
            if (string.Equals(item.Tag?.ToString(), tag, StringComparison.OrdinalIgnoreCase))
            {
                box.SelectedItem = item;
                return;
            }
        }
        var custom = new ComboBoxItem { Content = customLabel, Tag = tag };
        box.Items.Add(custom);
        box.SelectedItem = custom;
    }

    private async void AutoLockCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _store is null || AutoLockCombo.SelectedItem is not ComboBoxItem item) return;
        if (int.TryParse(item.Tag?.ToString(), out int v))
            await _store.UpdateSettingsAsync(new JsonObject { ["auto_lock_minutes"] = v });
    }

    private async void ClipboardCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _store is null || ClipboardCombo.SelectedItem is not ComboBoxItem item) return;
        if (int.TryParse(item.Tag?.ToString(), out int v))
            await _store.UpdateSettingsAsync(new JsonObject { ["clipboard_clear_seconds"] = v });
    }

    private async void ThemeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _store is null || ThemeCombo.SelectedItem is not ComboBoxItem item) return;
        if (item.Tag?.ToString() is string t)
            await _store.UpdateSettingsAsync(new JsonObject { ["theme_preference"] = t });
    }

    private async void LocaleCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _store is null || LocaleCombo.SelectedItem is not ComboBoxItem item) return;
        if (item.Tag?.ToString() is string l)
            await _store.SetLocaleAsync(l);
    }

    private async void HelloSwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _store is null) return;
        await _store.UpdateSettingsAsync(new JsonObject { ["biometric_unlock_enabled"] = HelloSwitch.IsOn });
    }

    private async void PinSwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _store is null) return;
        await _store.UpdateSettingsAsync(new JsonObject { ["pin_unlock_enabled"] = PinSwitch.IsOn });
    }

    private void CaptureSwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _store is null) return;
        _store.SetCaptureProtection(CaptureSwitch.IsOn);
    }

    private async void DensitySwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _store is null) return;
        await _store.UpdateSettingsAsync(new JsonObject { ["compact_density_enabled"] = DensitySwitch.IsOn });
    }

    private async void QuickAccessSwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _store is null) return;
        await _store.UpdateSettingsAsync(new JsonObject { ["quick_access_enabled"] = QuickAccessSwitch.IsOn });
    }

    private async void SshSwitch_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _store is null) return;
        await _store.UpdateSettingsAsync(new JsonObject { ["ssh_agent_enabled"] = SshSwitch.IsOn });
    }

    private void Store_PropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ClavigerVaultStore.CanImport) or nameof(ClavigerVaultStore.IsLocked))
        {
            bool canImport = _store?.CanImport ?? false;
            ImportVaultCard.IsEnabled = canImport;
            ImportVaultButton.IsEnabled = canImport;
        }
    }

    private async void ImportVaultButton_Click(object sender, RoutedEventArgs e)
    {
        await ImportFlowHelper.RunAsync(XamlRoot, _store);
    }
}
