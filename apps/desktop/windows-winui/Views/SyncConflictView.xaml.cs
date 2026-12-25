using System.ComponentModel;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Claviger.WinUI.Views;

public sealed partial class SyncConflictView : UserControl
{
    private ClavigerVaultStore? _store;

    public SyncConflictView()
    {
        InitializeComponent();
    }

    public void Initialize(ClavigerVaultStore store)
    {
        _store = store;
        ConflictList.ItemsSource = _store.ConflictFields;
        _store.PropertyChanged += Store_PropertyChanged;
        _store.LocaleChanged += Refresh;
        Refresh();
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ClavigerVaultStore.ConflictLocalRev) or nameof(ClavigerVaultStore.ConflictRemoteRev))
        {
            Refresh();
        }
    }

    private void Refresh()
    {
        if (_store is null) return;
        ConflictInfoBar.Title = Localizer.Get("conflict_banner_title", "Sync conflict detected");
        ConflictInfoBar.Message = Localizer.Get("conflict_banner_msg", "This item changed on both this PC and the server. Choose which revision to keep.");
        LocalRevHeader.Text = Localizer.Get("conflict_local_rev", "Local revision (this PC)");
        RemoteRevHeader.Text = Localizer.Get("conflict_remote_rev", "Remote revision (server)");
        FieldColHeader.Text = Localizer.Get("conflict_field_col", "Field");
        LocalColHeader.Text = Localizer.Get("conflict_local_col", "Local");
        RemoteColHeader.Text = Localizer.Get("conflict_remote_col", "Remote");
        DuplicateBtn.Content = Localizer.Get("conflict_keep_both", "Keep both (duplicate)");
        KeepRemoteBtn.Content = Localizer.Get("conflict_keep_remote", "Keep remote");
        KeepLocalBtn.Content = Localizer.Get("conflict_keep_local", "Keep local");
        LocalRevText.Text = string.IsNullOrWhiteSpace(_store.ConflictLocalRev)
            ? Localizer.Get("conflict_no_local", "No local changes")
            : _store.ConflictLocalRev;
        RemoteRevText.Text = string.IsNullOrWhiteSpace(_store.ConflictRemoteRev)
            ? Localizer.Get("conflict_no_remote", "No remote changes")
            : _store.ConflictRemoteRev;
    }

    private async void KeepLocal_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.ResolveConflictAsync("keep-local");
    }

    private async void KeepRemote_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.ResolveConflictAsync("keep-remote");
    }

    private async void Duplicate_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.ResolveConflictAsync("duplicate");
    }
}
