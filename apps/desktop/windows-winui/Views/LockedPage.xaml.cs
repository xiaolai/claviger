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
        if (_store is null || _store.IsBusy) return;
        string server = ServerBox.Text;
        string email = EmailBox.Text;
        string password = PasswordBox.Password;
        string otp = OtpBox.Text;
        bool remember = RememberBox.IsChecked == true;
        // Clear credential controls synchronously BEFORE awaiting network/kernel I/O.
        ClearInputs();
#if CLAVIGER_FIXTURE
        if (string.IsNullOrWhiteSpace(server) && string.IsNullOrWhiteSpace(password))
        {
            await _store.InitializeAsync("vault", null, null, "populated");
            return;
        }
#endif
        await _store.SignInRemoteAsync(server, email, password, otp, remember);
    }

    private async void OfflineButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null || _store.IsBusy) return;
        string server = ServerBox.Text;
        string email = EmailBox.Text;
        string password = PasswordBox.Password;
        ClearInputs();
        await _store.UnlockOfflineAsync(server, email, password);
    }

    private async void HelloButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null || _store.IsBusy) return;
        string server = ServerBox.Text;
        string email = EmailBox.Text;
        string password = PasswordBox.Password;
        ClearInputs();
        await _store.UnlockWithHelloAsync(server, email, password);
    }
}
