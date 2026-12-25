using System.ComponentModel;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Spina.Generated;

namespace Claviger.WinUI.Views;

public sealed partial class VaultShellPage : UserControl
{
    private ClavigerVaultStore? _store;
    private Action? _openQuickAccess;
    private Action? _clearSearchBox;
    private SpinaAdaptiveLayout _layout = SpinaAdaptive.Classify(1280, 840, SpinaPosture.Flat);
    private bool _suppressNav;
    private bool _suppressSelection;

    public VaultShellPage()
    {
        InitializeComponent();
    }

    public void Initialize(ClavigerVaultStore store, Action openQuickAccess, Action? clearSearchBox = null)
    {
        _store = store;
        _openQuickAccess = openQuickAccess;
        _clearSearchBox = clearSearchBox;
        VaultListView.ItemsSource = _store.Items;
        DetailPane.Initialize(_store);
        GeneratorView.Initialize(_store);
        SettingsView.Initialize(_store);
        ConflictView.Initialize(_store);
        _store.PropertyChanged += Store_PropertyChanged;
        _store.LocaleChanged += ApplyLocalization;
        _store.Items.CollectionChanged += (_, _) => SyncListEmpty();
        ApplyLocalization();
        SyncListEmpty();
    }

    private void ApplyLocalization()
    {
        NavAll.Content = Localizer.Get("all_items", "All Items");
        NavFavorites.Content = Localizer.Get("favorites", "Favorites");
        NavLogins.Content = Localizer.Get("logins", "Logins");
        NavNotes.Content = Localizer.Get("secure_notes", "Secure Notes");
        NavCards.Content = Localizer.Get("cards", "Cards");
        NavIdentities.Content = Localizer.Get("identities", "Identities");
        NavSsh.Content = Localizer.Get("ssh_keys", "SSH Keys");
        NavGenerator.Content = Localizer.Get("generator_title", "Generator");
        NavQuickAccess.Content = Localizer.Get("quick_access_title", "Quick Access");
        NavSync.Content = Localizer.Get("sync", "Sync");
        NavLock.Content = Localizer.Get("lock", "Lock Vault");
        string settingsLabel = Localizer.Get("settings", "Settings");
        NavSettings.Content = settingsLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(NavSettings, settingsLabel);
        ToolTipService.SetToolTip(NavSettings, settingsLabel);
        string syncTip = Localizer.Get("sync", "Sync vault");
        ToolTipService.SetToolTip(ListSyncButton, syncTip);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(ListSyncButton, syncTip);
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
            else if (_store?.SelectedItem is null && VaultListView.SelectedItem is not null)
            {
                _suppressSelection = true;
                try { VaultListView.SelectedItem = null; }
                finally { _suppressSelection = false; }
            }
        }
        else if (e.PropertyName is nameof(ClavigerVaultStore.IsVaultEmpty)
            or nameof(ClavigerVaultStore.IsFilterEmpty)
            or nameof(ClavigerVaultStore.ItemCount))
        {
            SyncListEmpty();
        }
    }

    private void SyncListEmpty()
    {
        if (_store is null) return;
        bool filteredEmpty = _store.IsFilterEmpty;
        bool vaultEmpty = _store.Items.Count == 0 && !filteredEmpty;
        bool showEmpty = vaultEmpty || filteredEmpty;
        EmptyStatePanel.Visibility = showEmpty ? Visibility.Visible : Visibility.Collapsed;
        VaultListView.Visibility = showEmpty ? Visibility.Collapsed : Visibility.Visible;
        if (filteredEmpty)
        {
            CountHeaderText.Text = $"0 / {_store.ItemCount}";
            EmptyTitleText.Text = Localizer.Get("empty_filter_title", "No matching items");
            EmptySubtitleText.Text = Localizer.Get("empty_filter_subtitle", "No entries match your current filter or search query.");
            EmptyCtaButton.Content = Localizer.Get("all_items", "Show all items");
        }
        else if (vaultEmpty)
        {
            CountHeaderText.Text = $"{Localizer.Get("all_items", "All Items")} (0)";
            EmptyTitleText.Text = Localizer.Get("empty_vault_no_items", "No items yet");
            EmptySubtitleText.Text = Localizer.Get("empty_vault_subtitle", "Add a login or import from 1Password, Bitwarden, or CSV.");
            EmptyCtaButton.Content = Localizer.Get("generator_title", "Open Generator");
        }
        else
        {
            string label = _store.IsFiltered ? Localizer.Get("items_label", "Items") : Localizer.Get("all_items", "All Items");
            CountHeaderText.Text = $"{label} ({_store.Items.Count})";
        }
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
            if (route == "settings") NavView.SelectedItem = NavSettings;
            else if (route == "generator") NavView.SelectedItem = NavGenerator;
            else if (route is "vault" or "item-detail" && _store is not null)
            {
                NavView.SelectedItem = _store.FolderFilter == 1
                    ? NavFavorites
                    : _store.TypeFilter switch
                    {
                        1 => NavLogins,
                        2 => NavNotes,
                        3 => NavCards,
                        4 => NavIdentities,
                        5 => NavSsh,
                        _ => NavAll,
                    };
            }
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

    private async void NavView_ItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
    {
        if (_store is null) return;
        string tag = args.InvokedItemContainer?.Tag?.ToString() ?? "";
        switch (tag)
        {
            case "action:quick-access":
                _openQuickAccess?.Invoke();
                break;
            case "action:sync":
                await _store.SyncAsync();
                break;
            case "action:lock":
                await _store.LockAsync();
                break;
            case "route:settings":
                if (_store.Route != "settings") await _store.NavigateAsync("settings");
                break;
        }
    }

    private async void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_suppressNav || _store is null) return;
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
            case "route:settings":
                await _store.NavigateAsync("settings");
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

    private async void VaultListView_ItemClick(object sender, ItemClickEventArgs e)
    {
        if (_store is null || e.ClickedItem is not VaultItemSummary summary) return;
        if (_layout.EffectivePaneCount == 1 && _store.SelectedItem?.Index == summary.Index)
        {
            await _store.SelectItemAsync(summary, openDetail: true);
        }
    }

    private async void SyncButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null) await _store.SyncAsync();
    }

    private async void EmptyCta_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        if (_store.IsFilterEmpty)
        {
            await _store.SetFilterAsync(0, 0);
            await _store.SearchAsync("");
            _clearSearchBox?.Invoke();
            _suppressNav = true;
            try { NavView.SelectedItem = NavAll; }
            finally { _suppressNav = false; }
        }
        else
        {
            await _store.NavigateAsync("generator");
        }
    }
}
