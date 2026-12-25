using System.Text.Json.Nodes;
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
        _loading = true;
        try
        {
            SelectTag(AutoLockCombo, _store.AutoLockMinutes.ToString());
            SelectTag(ClipboardCombo, _store.ClipboardClearSeconds.ToString());
            SelectTag(ThemeCombo, _store.ThemePreference);
            SelectTag(LocaleCombo, _store.Locale);
            HelloSwitch.IsOn = _store.BiometricUnlockEnabled;
            PinSwitch.IsOn = _store.PinUnlockEnabled;
            CaptureSwitch.IsOn = _store.CaptureProtectionEnabled;
            DensitySwitch.IsOn = _store.CompactDensityEnabled;
            QuickAccessSwitch.IsOn = _store.QuickAccessEnabled;
            SshSwitch.IsOn = _store.SshAgentEnabled;
        }
        finally
        {
            _loading = false;
        }
    }

    private static void SelectTag(ComboBox box, string tag)
    {
        foreach (var item in box.Items.OfType<ComboBoxItem>())
        {
            if (string.Equals(item.Tag?.ToString(), tag, StringComparison.OrdinalIgnoreCase))
            {
                box.SelectedItem = item;
                return;
            }
        }
        box.SelectedIndex = 0;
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
