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
        SubtitleText.Text = Localizer.Get("locked_subtitle", "Your vault is locked. Sign in or unlock your offline cache with master password.");
        ServerBox.Header = Localizer.Get("server_label", "Server URL");
        EmailBox.Header = Localizer.Get("email_label", "Email");
        string masterPassword = Localizer.Get("password_label", "Master password");
        PasswordBox.Header = masterPassword;
        PasswordBox.PlaceholderText = masterPassword;
        OtpBox.Header = Localizer.Get("otp_label", "2FA code (optional)");
        OtpBox.PlaceholderText = Localizer.Get("otp_placeholder", "6-digit code");
        RememberBox.Content = Localizer.Get("remember_offline", "Keep DPAPI-encrypted offline cache");
        string signInText = Localizer.Get("sign_in", "Unlock vault");
        UnlockButton.Content = signInText;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(UnlockButton, signInText);
        string offlineText = Localizer.Get("unlock_offline", "Offline cache");
        OfflineButton.Content = offlineText;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(OfflineButton, offlineText);
        string helloText = Localizer.Get("locked_hello_button", "Hello + password");
        HelloButton.Content = helloText;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(HelloButton, helloText);
        ToolTipService.SetToolTip(HelloButton, Localizer.Get("locked_hello_tooltip", "Verifies Windows Hello before decrypting the DPAPI offline cache with your master password."));
        FooterText.Text = Localizer.Get("locked_footer", "Zero-knowledge · Protected with Windows DPAPI & ZeroMemory");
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
