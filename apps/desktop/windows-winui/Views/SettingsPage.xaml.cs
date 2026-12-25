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
        LanguageCard.Header = Localizer.Get("language_label", "Language (22 locales)");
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
}
