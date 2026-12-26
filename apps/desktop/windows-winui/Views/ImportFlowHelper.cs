using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace Claviger.WinUI.Views;

/// <summary>
/// Shared WinUI 3 vault import wizard flow backed by Wave 1 `spina-kernel`
/// `import_preview` and `import_commit` commands (supports `.1pux`, `.1pif`, JSON, and CSV).
/// </summary>
public static class ImportFlowHelper
{
    public static async Task RunAsync(XamlRoot? xamlRoot, ClavigerVaultStore? store)
    {
        if (xamlRoot is null || store is null || store.IsLocked || store.IsBusy) return;
        if (!store.CanImport || store.OwnerHwnd == IntPtr.Zero) return;

        var picker = new FileOpenPicker
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            ViewMode = PickerViewMode.List,
        };
        picker.FileTypeFilter.Add(".1pux");
        picker.FileTypeFilter.Add(".1pif");
        picker.FileTypeFilter.Add(".json");
        picker.FileTypeFilter.Add(".csv");
        InitializeWithWindow.Initialize(picker, store.OwnerHwnd);

        var file = await picker.PickSingleFileAsync();
        if (file is null || string.IsNullOrWhiteSpace(file.Path)) return;

        var preview = await store.PreviewImportAsync(file.Path, "auto");
        if (preview is null) return;

        var content = new StackPanel
        {
            Spacing = 10,
            MinWidth = 400,
            MaxWidth = 520,
        };

        var subtitle = new TextBlock
        {
            Text = Localizer.Get(
                "import_subtitle_supported",
                "Supports 1Password (.1pux, .1pif), Bitwarden JSON/CSV, Chrome/Edge/Brave CSV, and Apple Passwords CSV."),
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        };
        content.Children.Add(subtitle);

        string summaryText =
            $"Format: {preview.Format}\n" +
            $"Total: {preview.Total} (Logins: {preview.Login}, Notes: {preview.Note}, Cards: {preview.Card}, Identities: {preview.Identity}, SSH: {preview.SshKey})\n" +
            $"Folders: {preview.FolderCount}  ·  Duplicates: {preview.DuplicateCount}  ·  Skipped: {preview.SkippedCount}";
        var summaryBlock = new TextBlock
        {
            Text = summaryText,
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["BodyTextBlockStyle"],
        };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetAutomationId(summaryBlock, "import-preview-summary");
        content.Children.Add(summaryBlock);

        if (preview.TotalWarningCount > 0)
        {
            var warningList = new ListView
            {
                MaxHeight = 160,
                SelectionMode = ListViewSelectionMode.None,
                ItemsSource = preview.Warnings.Select(w => w.DisplayText).ToList(),
            };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetAutomationId(warningList, "import-warnings-list");

            var expander = new Expander
            {
                Header = Localizer.Format("import_warnings_count_fmt", "Warnings (%d)", preview.TotalWarningCount),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                IsExpanded = false,
                Content = warningList,
            };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetAutomationId(expander, "import-warnings-expander");
            content.Children.Add(expander);
        }

        var skipCheck = new CheckBox
        {
            Content = Localizer.Get("import_skip_duplicates", "Skip Duplicates"),
            IsChecked = true,
        };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetAutomationId(skipCheck, "import-skip-duplicates-check");
        content.Children.Add(skipCheck);

        var privacyBlock = new TextBlock
        {
            Text = Localizer.Get("import_privacy_title", "Local-only zero-knowledge parsing"),
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        };
        content.Children.Add(privacyBlock);

        var dialog = new ContentDialog
        {
            XamlRoot = xamlRoot,
            Title = Localizer.Get("import_preview_title", "Import Preview"),
            Content = content,
            PrimaryButtonText = Localizer.Get("import_vault", "Import Vault Data"),
            CloseButtonText = Localizer.Get("cancel", "Cancel"),
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = preview.Total > 0,
        };

        void HideOnLock() => dialog.Hide();
        store.SessionCleared += HideOnLock;
        ContentDialogResult outcome;
        try
        {
            outcome = await dialog.ShowAsync();
        }
        finally
        {
            store.SessionCleared -= HideOnLock;
        }
        if (outcome == ContentDialogResult.Primary && preview.Total > 0 && !store.IsLocked)
        {
            await store.CommitImportAsync(file.Path, "auto", skipCheck.IsChecked ?? true);
        }
    }
}
