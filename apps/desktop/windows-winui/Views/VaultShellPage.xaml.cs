using System.ComponentModel;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Spina.Generated;
using Windows.ApplicationModel.DataTransfer;
using Windows.System;

namespace Claviger.WinUI.Views;

public sealed partial class VaultShellPage : UserControl
{
    private ClavigerVaultStore? _store;
    private Action? _openQuickAccess;
    private Action? _clearSearchBox;
    private SpinaAdaptiveLayout _layout = SpinaAdaptive.Classify(1280, 840, SpinaPosture.Flat);
    private readonly List<NavigationViewItem> _folderNavItems = [];
    private readonly Dictionary<NavigationViewItem, FolderItem> _folderNavMap = [];
    private int _selectedFolderIndex = -1;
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
        _store.FoldersChanged += RebuildFolderNavItems;
        _store.Items.CollectionChanged += (_, _) =>
        {
            SyncListEmpty();
            SyncBulkActionBar();
        };
        RebuildFolderNavItems();
        ApplyLocalization();
        SyncListEmpty();
        SyncBulkActionBar();
    }

    private void ApplyLocalization()
    {
        NavAll.Content = Localizer.Get("all_items", "All Items");
        NavFavorites.Content = Localizer.Get("favorites", "Favorites");
        NavUnfiled.Content = Localizer.Get("unfiled", "Unfiled");
        NavFoldersHeader.Content = Localizer.Get("folders", "Folders");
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
        string importLabel = Localizer.Get("import_vault", "Import Vault Data");
        ToolTipService.SetToolTip(ListImportButton, importLabel);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(ListImportButton, importLabel);
        EmptyImportButton.Content = importLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(EmptyImportButton, importLabel);
        string selectAllLabel = Localizer.Get("bulk_select_all", "Select All");
        string clearLabel = Localizer.Get("bulk_clear_selection", "Clear Selection");
        BulkSelectAllButton.Content = selectAllLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkSelectAllButton, selectAllLabel);
        BulkSummarySelectAllButton.Content = selectAllLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkSummarySelectAllButton, selectAllLabel);
        BulkClearButton.Content = clearLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkClearButton, clearLabel);
        BulkSummaryClearButton.Content = clearLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkSummaryClearButton, clearLabel);
        string moveLabel = Localizer.Get("bulk_move_to_folder", "Move to Folder");
        string removeLabel = Localizer.Get("bulk_remove_from_folder", "Remove from Folder");
        BulkMoveButton.Content = moveLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkMoveButton, moveLabel);
        BulkRemoveButton.Content = removeLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkRemoveButton, removeLabel);
        BulkSummaryMoveButton.Content = moveLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkSummaryMoveButton, moveLabel);
        BulkSummaryRemoveButton.Content = removeLabel;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(BulkSummaryRemoveButton, removeLabel);
        CtxMoveToFolderItem.Text = moveLabel;
        CtxRemoveFromFolderItem.Text = removeLabel;
        SyncListEmpty();
        SyncBulkActionBar();
    }

    private void RebuildFolderNavItems()
    {
        if (_store is null) return;
        foreach (var existing in _folderNavItems)
        {
            existing.DragOver -= FolderNavItem_DragOver;
            existing.DragLeave -= FolderNavItem_DragLeave;
            existing.Drop -= FolderNavItem_Drop;
            NavView.MenuItems.Remove(existing);
        }
        _folderNavItems.Clear();
        _folderNavMap.Clear();

        bool hasFolders = _store.Folders.Count > 0;
        NavFoldersSeparator.Visibility = hasFolders ? Visibility.Visible : Visibility.Collapsed;
        NavFoldersHeader.Visibility = hasFolders ? Visibility.Visible : Visibility.Collapsed;
        if (!hasFolders) return;

        int insertAt = NavView.MenuItems.IndexOf(NavFoldersHeader);
        if (insertAt < 0) return;
        insertAt += 1;

        foreach (var folder in _store.Folders)
        {
            var navItem = new NavigationViewItem
            {
                Content = folder.Name,
                Tag = $"folder:{folder.Index}",
                Icon = new FontIcon { Glyph = "\uE8B7" },
                AllowDrop = true,
            };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetAutomationId(navItem, $"nav-folder-{folder.Index}");
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(navItem, folder.Name);
            ToolTipService.SetToolTip(navItem, folder.Name);
            navItem.DragOver += FolderNavItem_DragOver;
            navItem.DragLeave += FolderNavItem_DragLeave;
            navItem.Drop += FolderNavItem_Drop;

            NavView.MenuItems.Insert(insertAt++, navItem);
            _folderNavItems.Add(navItem);
            _folderNavMap[navItem] = folder;
        }
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ClavigerVaultStore.Route))
        {
            if (_store is not null) SyncRoute(_store.Route);
        }
        else if (e.PropertyName is nameof(ClavigerVaultStore.SelectedItem))
        {
            if (VaultListView.SelectedItems.Count > 1 && _store?.SelectedItem is not null)
            {
                return;
            }
            if (_store?.SelectedItem is not null && !ReferenceEquals(VaultListView.SelectedItem, _store.SelectedItem))
            {
                _suppressSelection = true;
                try { VaultListView.SelectedItem = _store.SelectedItem; }
                finally { _suppressSelection = false; }
            }
            else if (_store?.SelectedItem is null && VaultListView.SelectedItems.Count > 0)
            {
                _suppressSelection = true;
                try { VaultListView.SelectedItems.Clear(); }
                finally { _suppressSelection = false; }
            }
        }
        else if (e.PropertyName is nameof(ClavigerVaultStore.IsVaultEmpty)
            or nameof(ClavigerVaultStore.IsFilterEmpty)
            or nameof(ClavigerVaultStore.ItemCount)
            or nameof(ClavigerVaultStore.CanImport))
        {
            SyncListEmpty();
        }
        else if (e.PropertyName is nameof(ClavigerVaultStore.SelectedCount)
            or nameof(ClavigerVaultStore.HasMultiSelection)
            or nameof(ClavigerVaultStore.IsBusy))
        {
            SyncBulkActionBar();
        }
    }

    private void VaultSplitGrid_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        SyncBulkActionBar();
    }

    private void SyncBulkActionBar()
    {
        if (_store is null) return;
        int count = _store.SelectedItems.Count;
        bool multiActive = count > 1 && !_store.IsLocked;
        bool twoPane = _layout.EffectivePaneCount > 1;
        string countLabel = Localizer.Format("bulk_selected_count_fmt", "%d selected", count);

        BulkActionBar.Visibility = multiActive && !twoPane ? Visibility.Visible : Visibility.Collapsed;
        BulkCountText.Text = countLabel;
        BulkMoveButton.IsEnabled = !_store.IsBusy && count > 0;
        BulkRemoveButton.IsEnabled = !_store.IsBusy && count > 0;

        bool showSummary = multiActive && twoPane;
        BulkSummaryPane.Visibility = showSummary ? Visibility.Visible : Visibility.Collapsed;
        DetailPane.Visibility = showSummary ? Visibility.Collapsed : (twoPane || _store.Route == "item-detail" ? Visibility.Visible : Visibility.Collapsed);
        if (showSummary)
        {
            BulkSummaryCountText.Text = countLabel;
            var previewTitles = _store.SelectedItems
                .Take(4)
                .Select(i => i.Title)
                .Where(t => !string.IsNullOrWhiteSpace(t))
                .ToList();
            int remaining = count - previewTitles.Count;
            BulkSummaryNamesText.Text = remaining > 0
                ? $"{string.Join(", ", previewTitles)} +{remaining}"
                : string.Join(", ", previewTitles);
            double listWidth = VaultSplitGrid.ColumnDefinitions[0].Width.IsAbsolute
                ? VaultSplitGrid.ColumnDefinitions[0].Width.Value
                : 300;
            double availDetail = VaultSplitGrid.ActualWidth > 0
                ? Math.Max(0, VaultSplitGrid.ActualWidth - listWidth)
                : (ActualWidth > 0 ? Math.Max(0, ActualWidth - listWidth) : 420);
            bool stackActions = availDetail < 420;
            var orientation = stackActions ? Orientation.Vertical : Orientation.Horizontal;
            var align = stackActions ? HorizontalAlignment.Stretch : HorizontalAlignment.Center;
            BulkSummaryActionsPanel.Orientation = orientation;
            BulkSummaryActionsPanel.HorizontalAlignment = align;
            BulkSummarySecondaryPanel.Orientation = orientation;
            BulkSummarySecondaryPanel.HorizontalAlignment = align;
            BulkSummaryMoveButton.HorizontalAlignment = align;
            BulkSummaryRemoveButton.HorizontalAlignment = align;
            BulkSummarySelectAllButton.HorizontalAlignment = align;
            BulkSummaryClearButton.HorizontalAlignment = align;
            BulkSummaryMoveButton.IsEnabled = !_store.IsBusy;
            BulkSummaryRemoveButton.IsEnabled = !_store.IsBusy;
        }
        else
        {
            BulkSummaryCountText.Text = string.Empty;
            BulkSummaryNamesText.Text = string.Empty;
        }
    }

    private void SyncListEmpty()
    {
        if (_store is null) return;
        bool filteredEmpty = _store.IsFilterEmpty;
        bool vaultEmpty = _store.Items.Count == 0 && !filteredEmpty;
        bool showEmpty = vaultEmpty || filteredEmpty;
        ListImportButton.Visibility = _store.CanImport && !_store.IsLocked ? Visibility.Visible : Visibility.Collapsed;
        EmptyImportButton.Visibility = vaultEmpty && _store.CanImport ? Visibility.Visible : Visibility.Collapsed;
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
            EmptySubtitleText.Text = Localizer.Get(
                "import_subtitle_supported",
                "Supports 1Password (.1pux, .1pif), Bitwarden JSON/CSV, Chrome/Edge/Brave CSV, and Apple Passwords CSV.");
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
                if (_store.FolderFilter == 1)
                {
                    NavView.SelectedItem = NavFavorites;
                }
                else if (_store.FolderFilter == 2)
                {
                    NavView.SelectedItem = NavUnfiled;
                }
                else if (_store.FolderFilter == 3)
                {
                    NavView.SelectedItem = _folderNavItems.FirstOrDefault(n =>
                        _folderNavMap.TryGetValue(n, out var f) && f.Index == _selectedFolderIndex) ?? NavAll;
                }
                else
                {
                    NavView.SelectedItem = _store.TypeFilter switch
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
            VaultSplitGrid.ColumnDefinitions[0].Width = new GridLength(_layout.SizeClass == SpinaSizeClass.Wide ? 360 : 300);
            VaultSplitGrid.ColumnDefinitions[1].Width = new GridLength(1, GridUnitType.Star);
        }
        SyncBulkActionBar();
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
                _selectedFolderIndex = -1;
                await _store.SetFilterAsync(0, 0);
                await _store.NavigateAsync("vault");
                break;
            case "favorites":
                _selectedFolderIndex = -1;
                await _store.SetFilterAsync(0, 1);
                await _store.NavigateAsync("vault");
                break;
            case "unfiled":
                _selectedFolderIndex = -1;
                await _store.SetFilterAsync(0, 2);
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
                    _selectedFolderIndex = -1;
                    await _store.SetFilterAsync(typeId, 0);
                    await _store.NavigateAsync("vault");
                }
                else if (tag.StartsWith("folder:", StringComparison.Ordinal) && int.TryParse(tag[7..], out int folderIdx))
                {
                    _selectedFolderIndex = folderIdx;
                    await _store.SetFilterAsync(0, 3, folderIdx);
                    await _store.NavigateAsync("vault");
                }
                break;
        }
    }

    private async void VaultListView_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelection || _store is null) return;
        var selected = VaultListView.SelectedItems.OfType<VaultItemSummary>().ToList();
        _store.SetSelectedItems(selected);
        SyncBulkActionBar();
        if (selected.Count == 1)
        {
            var summary = selected[0];
            if (_store.SelectedItem?.Index == summary.Index && _layout.EffectivePaneCount > 1) return;
            bool openDetail = _layout.EffectivePaneCount == 1;
            await _store.SelectItemAsync(summary, openDetail);
        }
    }

    private async void VaultListView_ItemClick(object sender, ItemClickEventArgs e)
    {
        if (_store is null || e.ClickedItem is not VaultItemSummary summary) return;
        if (VaultListView.SelectedItems.Count <= 1
            && _layout.EffectivePaneCount == 1
            && _store.SelectedItem?.Index == summary.Index)
        {
            await _store.SelectItemAsync(summary, openDetail: true);
        }
    }

    private void VaultListItem_RightTapped(object sender, RightTappedRoutedEventArgs e)
    {
        if (_store is null || sender is not FrameworkElement fe || fe.DataContext is not VaultItemSummary item) return;
        if (!VaultListView.SelectedItems.Contains(item))
        {
            _suppressSelection = true;
            try
            {
                VaultListView.SelectedItems.Clear();
                VaultListView.SelectedItems.Add(item);
            }
            finally
            {
                _suppressSelection = false;
            }
            _store.SetSelectedItems([item]);
            SyncBulkActionBar();
        }
    }

    private void RowContextFlyout_Opening(object sender, object e)
    {
        PopulateFolderMenu(CtxMoveToFolderItem.Items);
        bool hasSelection = GetSelectedIds().Count > 0;
        CtxMoveToFolderItem.IsEnabled = hasSelection;
        CtxRemoveFromFolderItem.IsEnabled = hasSelection;
    }

    private void BulkMoveFlyout_Opening(object sender, object e)
    {
        PopulateFolderMenu(BulkMoveFlyout.Items);
    }

    private void BulkSummaryMoveFlyout_Opening(object sender, object e)
    {
        PopulateFolderMenu(BulkSummaryMoveFlyout.Items);
    }

    private void PopulateFolderMenu(IList<MenuFlyoutItemBase> menuItems)
    {
        menuItems.Clear();
        if (_store is null) return;
        if (_store.Folders.Count == 0)
        {
            menuItems.Add(new MenuFlyoutItem
            {
                Text = Localizer.Get("bulk_no_folders", "No folders yet. Create a folder first."),
                IsEnabled = false,
            });
            return;
        }
        foreach (var folder in _store.Folders)
        {
            string targetId = folder.Id;
            var mi = new MenuFlyoutItem
            {
                Text = folder.Name,
                Icon = new FontIcon { Glyph = "\uE8B7" },
            };
            mi.Click += async (_, _) => await MoveSelectedToFolderAsync(targetId);
            menuItems.Add(mi);
        }
    }

    private IReadOnlyList<string> GetSelectedIds() =>
        BulkSelectionHelper.NormalizeIds(
            VaultListView.SelectedItems.OfType<VaultItemSummary>().Select(i => i.Id));

    private async Task MoveSelectedToFolderAsync(string? folderId)
    {
        if (_store is null) return;
        var ids = GetSelectedIds();
        if (ids.Count == 0) return;
        bool ok = await _store.BulkMoveFolderAsync(ids, folderId);
        if (!ok && _store.LastBulkMoveRequiresReprompt && !_store.IsLocked && XamlRoot is not null)
        {
            var passwordBox = new PasswordBox
            {
                PlaceholderText = Localizer.Get("master_password", "Master Password"),
            };
            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = Localizer.Get(
                    string.IsNullOrWhiteSpace(folderId) ? "bulk_remove_from_folder" : "bulk_move_to_folder",
                    string.IsNullOrWhiteSpace(folderId) ? "Remove from Folder" : "Move to Folder"),
                Content = passwordBox,
                PrimaryButtonText = Localizer.Get("confirm", "Confirm"),
                CloseButtonText = Localizer.Get("cancel", "Cancel"),
                DefaultButton = ContentDialogButton.Primary,
            };
            void HideOnLock() => dialog.Hide();
            _store.SessionCleared += HideOnLock;
            ContentDialogResult choice;
            string proof;
            try
            {
                choice = await dialog.ShowAsync();
                proof = passwordBox.Password;
            }
            finally
            {
                _store.SessionCleared -= HideOnLock;
                passwordBox.Password = string.Empty;
            }
            if (choice == ContentDialogResult.Primary && !string.IsNullOrEmpty(proof) && !_store.IsLocked)
            {
                ok = await _store.BulkMoveFolderAsync(ids, folderId, proof);
            }
        }
        if (ok)
        {
            ClearListSelection();
        }
    }

    private async void BulkRemoveFolder_Click(object sender, RoutedEventArgs e)
    {
        await MoveSelectedToFolderAsync(null);
    }

    private void BulkSelectAll_Click(object sender, RoutedEventArgs e)
    {
        SelectAllVisible();
    }

    private void BulkClear_Click(object sender, RoutedEventArgs e)
    {
        ClearListSelection();
    }

    private void SelectAllAccel_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        SelectAllVisible();
        args.Handled = true;
    }

    private void ClearSelectionAccel_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (VaultListView.SelectedItems.Count > 0)
        {
            ClearListSelection();
            args.Handled = true;
        }
    }

    private void SelectAllVisible()
    {
        if (_store is null) return;
        _suppressSelection = true;
        try
        {
            VaultListView.SelectedItems.Clear();
            foreach (var item in _store.Items)
            {
                VaultListView.SelectedItems.Add(item);
            }
        }
        finally
        {
            _suppressSelection = false;
        }
        _store.SetSelectedItems(_store.Items.ToList());
        SyncBulkActionBar();
    }

    private void ClearListSelection()
    {
        _suppressSelection = true;
        try { VaultListView.SelectedItems.Clear(); }
        finally { _suppressSelection = false; }
        _store?.SetSelectedItems([]);
        SyncBulkActionBar();
    }

    private void VaultListView_DragItemsStarting(object sender, DragItemsStartingEventArgs e)
    {
        var dragged = e.Items.OfType<VaultItemSummary>().ToList();
        var idsSource = VaultListView.SelectedItems.Count > 1 && dragged.Any(d => VaultListView.SelectedItems.Contains(d))
            ? VaultListView.SelectedItems.OfType<VaultItemSummary>()
            : dragged;
        var ids = BulkSelectionHelper.NormalizeIds(idsSource.Select(i => i.Id));
        if (ids.Count == 0)
        {
            e.Cancel = true;
            return;
        }
        e.Data.RequestedOperation = DataPackageOperation.Move;
        if (_store is null)
        {
            e.Cancel = true;
            return;
        }
        e.Data.SetData(BulkSelectionHelper.DragCipherIdsFormat, BulkSelectionHelper.SerializeIdsForSession(ids, _store.DragSessionToken));
    }

    private void FolderNavItem_DragOver(object sender, DragEventArgs e)
    {
        if (sender is not NavigationViewItem navItem || !e.DataView.Contains(BulkSelectionHelper.DragCipherIdsFormat))
        {
            return;
        }
        e.AcceptedOperation = DataPackageOperation.Move;
        e.DragUIOverride.Caption = Localizer.Get("bulk_move_to_folder", "Move to Folder");
        e.DragUIOverride.IsCaptionVisible = true;
        e.DragUIOverride.IsContentVisible = true;
        if (Application.Current.Resources.TryGetValue("ClavigerBrushPrimary", out var brushObj) && brushObj is Brush brush)
        {
            navItem.BorderBrush = brush;
            navItem.BorderThickness = new Thickness(1.5);
        }
    }

    private void FolderNavItem_DragLeave(object sender, DragEventArgs e)
    {
        if (sender is NavigationViewItem navItem)
        {
            navItem.BorderBrush = null;
            navItem.BorderThickness = new Thickness(0);
        }
    }

    private async void FolderNavItem_Drop(object sender, DragEventArgs e)
    {
        if (sender is not NavigationViewItem navItem) return;
        navItem.BorderBrush = null;
        navItem.BorderThickness = new Thickness(0);
        if (_store is null || !_folderNavMap.TryGetValue(navItem, out var folder)) return;
        if (!e.DataView.Contains(BulkSelectionHelper.DragCipherIdsFormat)) return;
        string? rawPayload = null;
        try
        {
            rawPayload = await e.DataView.GetDataAsync(BulkSelectionHelper.DragCipherIdsFormat) as string;
        }
        catch
        {
            return;
        }
        var ids = BulkSelectionHelper.DeserializeIdsForSession(rawPayload, _store.DragSessionToken);
        if (ids.Count == 0) return;
        bool ok = await _store.BulkMoveFolderAsync(ids, folder.Id);
        if (ok)
        {
            ClearListSelection();
        }
    }

    private async void ImportButton_Click(object sender, RoutedEventArgs e)
    {
        await ImportFlowHelper.RunAsync(XamlRoot, _store);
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
