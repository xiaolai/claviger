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
            return;
        }
#endif
        await _store.SignInRemoteAsync(
            ServerBox.Text,
            EmailBox.Text,
            PasswordBox.Password,
            OtpBox.Text,
            RememberBox.IsChecked == true);
        PasswordBox.Password = string.Empty;
    }

    private async void OfflineButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        await _store.UnlockOfflineAsync(ServerBox.Text, EmailBox.Text, PasswordBox.Password);
        PasswordBox.Password = string.Empty;
    }

    private async void HelloButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        await _store.UnlockWithHelloAsync(ServerBox.Text, EmailBox.Text, PasswordBox.Password);
        PasswordBox.Password = string.Empty;
    }
}
