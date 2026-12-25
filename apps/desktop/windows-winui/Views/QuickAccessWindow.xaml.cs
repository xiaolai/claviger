using System.Runtime.InteropServices;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;

namespace Claviger.WinUI.Views;

/// <summary>
/// Compact transient DesktopAcrylic lookup window (never used for main scrolling content).
/// Copies strictly by the chosen item's index and closes only after clipboard write succeeds.
/// </summary>
public sealed partial class QuickAccessWindow : Window
{
    private readonly ClavigerVaultStore _store;

    [DllImport("User32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    public QuickAccessWindow(ClavigerVaultStore store)
    {
        _store = store;
        InitializeComponent();
        SystemBackdrop = new DesktopAcrylicBackdrop();
        ExtendsContentIntoTitleBar = true;
        var elTheme = _store.ThemePreference.ToLowerInvariant() switch
        {
            "light" => ElementTheme.Light,
            "dark" => ElementTheme.Dark,
            _ => ElementTheme.Default,
        };
        QuickRoot.RequestedTheme = elTheme;
        QuickRoot.ActualThemeChanged += (_, _) => UpdateCaptionColors();
        UpdateCaptionColors();

        IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        uint dpi = GetDpiForWindow(hwnd);
        double scale = dpi > 0 ? dpi / 96.0 : 1.0;
        AppWindow.Resize(new SizeInt32((int)Math.Round(520 * scale), (int)Math.Round(380 * scale)));

        QuickList.ItemsSource = _store.Items;
        ApplyLocalization();
        _store.LocaleChanged += ApplyLocalization;
        Closed += (_, _) => _store.LocaleChanged -= ApplyLocalization;
        Activated += (_, _) => QuickSearchBox.Focus(FocusState.Programmatic);
    }

    private void ApplyLocalization()
    {
        Title = Localizer.Get("quick_access_title", "Claviger Quick Access");
        QuickSearchBox.PlaceholderText = Localizer.Get("quick_access_hint", "Type to search, Enter to copy, Esc to close");
        FooterText.Text = Localizer.Get("quick_access_footer", "Esc to close · Protected clipboard (auto-clears)");
    }

    private void UpdateCaptionColors()
    {
        if (!Microsoft.UI.Windowing.AppWindowTitleBar.IsCustomizationSupported()) return;
        bool dark = QuickRoot.ActualTheme == ElementTheme.Dark;
        AppWindow.TitleBar.ButtonForegroundColor = dark ? Microsoft.UI.Colors.White : Microsoft.UI.Colors.Black;
        AppWindow.TitleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
        AppWindow.TitleBar.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;
    }

    private async void QuickSearchBox_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        if (args.Reason == AutoSuggestionBoxTextChangeReason.UserInput)
        {
            await _store.SearchAsync(sender.Text);
        }
    }

    private async void QuickSearchBox_QuerySubmitted(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args)
    {
        await _store.SearchAsync(args.QueryText ?? sender.Text);
        if (!string.Equals(_store.SearchQuery, args.QueryText ?? sender.Text, StringComparison.Ordinal))
            return;
        if (_store.Items.FirstOrDefault() is VaultItemSummary first)
        {
            if (await _store.CopyFieldForItemAsync(first.Index, "password"))
            {
                Close();
            }
        }
    }

    private async void QuickList_ItemClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is VaultItemSummary summary)
        {
            if (await _store.CopyFieldForItemAsync(summary.Index, "password"))
            {
                Close();
            }
        }
    }

    private void CloseAccel_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        Close();
    }
}
