using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace Claviger.WinUI.Views;

public sealed partial class LockedPage : UserControl
{
    private ClavigerVaultStore? _store;

    public LockedPage()
    {
        InitializeComponent();
    }

    public void Initialize(ClavigerVaultStore store)
    {
        _store = store;
        _store.SessionCleared += ClearInputs;
        _store.LocaleChanged += ApplyLocalization;
        ApplyLocalization();
    }

    private void ApplyLocalization()
    {
        ServerBox.Header = Localizer.Get("server_label", "Server URL");
        EmailBox.Header = Localizer.Get("email_label", "Email");
        PasswordBox.Header = Localizer.Get("password_label", "Master password");
        OtpBox.Header = Localizer.Get("otp_label", "2FA code (optional)");
        RememberBox.Content = Localizer.Get("remember_offline", "Keep DPAPI-encrypted offline cache");
        UnlockButton.Content = Localizer.Get("sign_in", "Unlock vault");
        OfflineButton.Content = Localizer.Get("unlock_offline", "Offline cache");
    }

    private void ClearInputs()
    {
        PasswordBox.Password = string.Empty;
        OtpBox.Text = string.Empty;
    }

    private async void UnlockButton_Click(object sender, RoutedEventArgs e)
    {
        await SubmitSignInAsync();
    }

    private async void PasswordBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            await SubmitSignInAsync();
            e.Handled = true;
        }
    }

    private async Task SubmitSignInAsync()
    {
        if (_store is null) return;
#if CLAVIGER_FIXTURE
        if (string.IsNullOrWhiteSpace(ServerBox.Text) && string.IsNullOrWhiteSpace(PasswordBox.Password))
        {
            await _store.InitializeAsync("vault", null, null, "populated");
            ClearInputs();
            return;
        }
#endif
        try
        {
            await _store.SignInRemoteAsync(
                ServerBox.Text,
                EmailBox.Text,
                PasswordBox.Password,
                OtpBox.Text,
                RememberBox.IsChecked == true);
        }
        finally
        {
            ClearInputs();
        }
    }

    private async void OfflineButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        try
        {
            await _store.UnlockOfflineAsync(ServerBox.Text, EmailBox.Text, PasswordBox.Password);
        }
        finally
        {
            ClearInputs();
        }
    }

    private async void HelloButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        try
        {
            await _store.UnlockWithHelloAsync(ServerBox.Text, EmailBox.Text, PasswordBox.Password);
        }
        finally
        {
            ClearInputs();
        }
    }
}
