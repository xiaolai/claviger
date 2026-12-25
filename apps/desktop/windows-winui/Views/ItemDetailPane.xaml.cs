using System.ComponentModel;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Claviger.WinUI.Views;

public sealed partial class ItemDetailPane : UserControl
{
    private ClavigerVaultStore? _store;
    private DispatcherTimer? _totpTimer;

    public ItemDetailPane()
    {
        InitializeComponent();
        Loaded += (_, _) => _totpTimer?.Start();
        Unloaded += (_, _) => _totpTimer?.Stop();
    }

    public void Initialize(ClavigerVaultStore store)
    {
        _store = store;
        _store.PropertyChanged += Store_PropertyChanged;
        _store.LocaleChanged += Refresh;
        _totpTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _totpTimer.Tick += async (_, _) =>
        {
            if (_store is not null && !_store.IsLocked && _store.SelectedItem?.HasTotp == true)
            {
                await _store.RefreshTotpAsync();
            }
        };
        if (IsLoaded) _totpTimer.Start();
        Refresh();
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ClavigerVaultStore.SelectedItem)
            or nameof(ClavigerVaultStore.IsSecretRevealed)
            or nameof(ClavigerVaultStore.RevealedSecret)
            or nameof(ClavigerVaultStore.TotpCode)
            or nameof(ClavigerVaultStore.TotpRemainingSeconds)
            or nameof(ClavigerVaultStore.TotpProgress))
        {
            Refresh();
        }
    }

    private void Refresh()
    {
        if (_store is null) return;
        var item = _store.SelectedItem;
        if (item is null)
        {
            // Wipe live visual tree text controls so revealed secrets never linger after deselection or lock.
            BadgeText.Text = "";
            ItemTitleText.Text = "";
            ItemSubtitleText.Text = "";
            UsernameText.Text = "";
            PasswordText.Text = "";
            TotpCodeText.Text = "";
            TotpSecondsText.Text = "";
            TotpRing.Value = 0;
            NotesText.Text = "";
            RevealToggle.IsChecked = false;
            EmptyDetailTitleText.Text = Localizer.Get("select_item_title", "Select a vault item");
            EmptyDetailSubtitleText.Text = Localizer.Get("select_item_subtitle", "Choose an entry to inspect credentials, TOTP, passkeys, and notes.");
            EmptyDetailPanel.Visibility = Visibility.Visible;
            DetailScroll.Visibility = Visibility.Collapsed;
            return;
        }
        EmptyDetailPanel.Visibility = Visibility.Collapsed;
        DetailScroll.Visibility = Visibility.Visible;
        BadgeText.Text = item.BadgeInitial;
        ItemTitleText.Text = item.Title;
        ItemSubtitleText.Text = item.Subtitle;
        FolderChip.Visibility = string.IsNullOrWhiteSpace(item.Folder) ? Visibility.Collapsed : Visibility.Visible;
        FolderChipText.Text = item.Folder;
        UsernameText.Text = string.IsNullOrWhiteSpace(item.Username) ? "—" : item.Username;
        RevealToggle.IsChecked = _store.IsSecretRevealed;
        PasswordText.Text = _store.IsSecretRevealed ? _store.RevealedSecret : "••••••••••••••••••••";
        TotpCard.Visibility = item.HasTotp ? Visibility.Visible : Visibility.Collapsed;
        TotpCodeText.Text = _store.TotpCode;
        TotpSecondsText.Text = _store.TotpRemainingSeconds.ToString();
        TotpRing.Value = Math.Clamp(_store.TotpProgress * 100.0, 0, 100);
        PasskeysLabel.Text = Localizer.Get("passkeys_label", "Passkeys");
        AttachmentsLabel.Text = Localizer.Get("attachments_label", "Attachments");
        PasskeyCountText.Text = Localizer.Format("enrolled_count_fmt", "%d enrolled", item.PasskeyCount);
        AttachmentCountText.Text = item.AttachmentCount == 1
            ? Localizer.Get("files_count_one", "1 file")
            : Localizer.Format("files_count_fmt", "%d files", item.AttachmentCount);
        NotesText.Text = string.IsNullOrWhiteSpace(item.Notes) ? Localizer.Get("no_notes_recorded", "No notes recorded.") : item.Notes;

        string copyUser = Localizer.Get("copy_username", "Copy username");
        string copyPass = Localizer.Get("copy_password", "Copy password");
        string copyTotp = Localizer.Get("copy_code", "Copy authenticator code");
        string revealLbl = _store.IsSecretRevealed ? Localizer.Get("hide", "Hide") : Localizer.Get("reveal", "Reveal");
        UsernameLabel.Text = Localizer.Get("username_label", "Username");
        PasswordLabel.Text = Localizer.Get("item_password_label", "Password");
        TotpLabel.Text = Localizer.Get("item_totp_label", "One-time code (TOTP)");
        NotesLabel.Text = Localizer.Get("notes_label", "Notes");
        ToolTipService.SetToolTip(RevealToggle, revealLbl);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(RevealToggle, revealLbl);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(CopyUserBtn, copyUser);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(CopyPassBtn, copyPass);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(CopyTotpBtn, copyTotp);
    }

    private async void CopyUsername_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.CopyFieldAsync("username");
    }

    private async void RevealToggle_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.ToggleRevealSecretAsync();
    }

    private async void CopyPassword_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.CopyFieldAsync("password");
    }

    private async void CopyTotp_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.CopyFieldAsync("totp");
    }
}
