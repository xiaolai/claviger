using System.ComponentModel;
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
        LocalRevText.Text = string.IsNullOrWhiteSpace(_store.ConflictLocalRev) ? "No local changes" : _store.ConflictLocalRev;
        RemoteRevText.Text = string.IsNullOrWhiteSpace(_store.ConflictRemoteRev) ? "No remote changes" : _store.ConflictRemoteRev;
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
