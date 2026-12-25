using System.ComponentModel;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Spina.Generated;

namespace Claviger.WinUI.Views;

public sealed partial class VaultShellPage : UserControl
{
    private ClavigerVaultStore? _store;
    private Action? _openQuickAccess;
    private SpinaAdaptiveLayout _layout = SpinaAdaptive.Classify(1280, 840, SpinaPosture.Flat);
    private bool _suppressNav;
    private bool _suppressSelection;

    public VaultShellPage()
    {
        InitializeComponent();
    }

    public void Initialize(ClavigerVaultStore store, Action openQuickAccess)
    {
        _store = store;
        _openQuickAccess = openQuickAccess;
        VaultListView.ItemsSource = _store.Items;
        DetailPane.Initialize(_store);
        GeneratorView.Initialize(_store);
        SettingsView.Initialize(_store);
        ConflictView.Initialize(_store);
        _store.PropertyChanged += Store_PropertyChanged;
        _store.Items.CollectionChanged += (_, _) => SyncListEmpty();
        SyncListEmpty();
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ClavigerVaultStore.Route))
        {
            if (_store is not null) SyncRoute(_store.Route);
        }
        else if (e.PropertyName is nameof(ClavigerVaultStore.SelectedItem))
        {
            if (_store?.SelectedItem is not null && !ReferenceEquals(VaultListView.SelectedItem, _store.SelectedItem))
            {
                _suppressSelection = true;
                try { VaultListView.SelectedItem = _store.SelectedItem; }
                finally { _suppressSelection = false; }
            }
        }
        else if (e.PropertyName is nameof(ClavigerVaultStore.IsVaultEmpty) or nameof(ClavigerVaultStore.ItemCount))
        {
            SyncListEmpty();
        }
    }

    private void SyncListEmpty()
    {
        if (_store is null) return;
        bool empty = _store.Items.Count == 0;
        EmptyStatePanel.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
        VaultListView.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
        CountHeaderText.Text = empty ? "All Items (0)" : $"Items ({_store.Items.Count})";
    }

    public void ApplyLayout(SpinaAdaptiveLayout layout)
    {
        _layout = layout;
        NavView.PaneDisplayMode = layout.SizeClass switch
        {
            SpinaSizeClass.Wide => NavigationViewPaneDisplayMode.Left,
            SpinaSizeClass.Expanded => NavigationViewPaneDisplayMode.LeftCompact,
            _ => NavigationViewPaneDisplayMode.LeftMinimal,
        };
        if (_store is not null) UpdateSplitColumns(_store.Route);
    }

    public void TogglePane()
    {
        NavView.IsPaneOpen = !NavView.IsPaneOpen;
    }

    public void SyncRoute(string route)
    {
        VaultSplitGrid.Visibility = route is "vault" or "item-detail" ? Visibility.Visible : Visibility.Collapsed;
        GeneratorView.Visibility = route == "generator" ? Visibility.Visible : Visibility.Collapsed;
        SettingsView.Visibility = route == "settings" ? Visibility.Visible : Visibility.Collapsed;
        ConflictView.Visibility = route == "sync-conflict" ? Visibility.Visible : Visibility.Collapsed;
        UpdateSplitColumns(route);

        _suppressNav = true;
        try
        {
            if (route == "settings") NavView.SelectedItem = NavView.SettingsItem;
            else if (route == "generator") NavView.SelectedItem = NavView.MenuItems.OfType<NavigationViewItem>().FirstOrDefault(i => i.Tag?.ToString() == "route:generator");
        }
        finally
        {
            _suppressNav = false;
        }
    }

    private void UpdateSplitColumns(string route)
    {
        bool singlePane = _layout.EffectivePaneCount == 1;
        if (singlePane && route == "item-detail")
        {
            ListPane.Visibility = Visibility.Collapsed;
            DetailPane.Visibility = Visibility.Visible;
            VaultSplitGrid.ColumnDefinitions[0].Width = new GridLength(0);
            VaultSplitGrid.ColumnDefinitions[1].Width = new GridLength(1, GridUnitType.Star);
        }
        else if (singlePane)
        {
            ListPane.Visibility = Visibility.Visible;
            DetailPane.Visibility = Visibility.Collapsed;
            VaultSplitGrid.ColumnDefinitions[0].Width = new GridLength(1, GridUnitType.Star);
            VaultSplitGrid.ColumnDefinitions[1].Width = new GridLength(0);
        }
        else
        {
            ListPane.Visibility = Visibility.Visible;
            DetailPane.Visibility = Visibility.Visible;
            VaultSplitGrid.ColumnDefinitions[0].Width = new GridLength(_layout.SizeClass == SpinaSizeClass.Wide ? 360 : 300);
            VaultSplitGrid.ColumnDefinitions[1].Width = new GridLength(1, GridUnitType.Star);
        }
    }

    private async void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_suppressNav || _store is null) return;
        if (args.IsSettingsSelected)
        {
            await _store.NavigateAsync("settings");
            return;
        }
        if (args.SelectedItemContainer is not NavigationViewItem item) return;
        string tag = item.Tag?.ToString() ?? "";
        switch (tag)
        {
            case "all":
                await _store.SetFilterAsync(0, 0);
                await _store.NavigateAsync("vault");
                break;
            case "favorites":
                await _store.SetFilterAsync(0, 1);
                await _store.NavigateAsync("vault");
                break;
            case "route:generator":
                await _store.NavigateAsync("generator");
                break;
            case "action:quick-access":
                _openQuickAccess?.Invoke();
                break;
            case "action:sync":
                await _store.SyncAsync();
                break;
            case "action:lock":
                await _store.LockAsync();
                break;
            default:
                if (tag.StartsWith("type:", StringComparison.Ordinal) && int.TryParse(tag[5..], out int typeId))
                {
                    await _store.SetFilterAsync(typeId, 0);
                    await _store.NavigateAsync("vault");
                }
                break;
        }
    }

    private async void VaultListView_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelection || _store is null || VaultListView.SelectedItem is not VaultItemSummary summary) return;
        if (_store.SelectedItem?.Index == summary.Index && _layout.EffectivePaneCount > 1) return;
        bool openDetail = _layout.EffectivePaneCount == 1;
        await _store.SelectItemAsync(summary, openDetail);
    }

    private async void SyncButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.SyncAsync();
    }

    private async void EmptyCta_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.NavigateAsync("generator");
    }
}
