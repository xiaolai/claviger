using System.ComponentModel;
using System.Runtime.InteropServices;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Claviger.WinUI.Views;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Spina.Generated;
using Windows.Graphics;

namespace Claviger.WinUI;

public sealed partial class MainWindow : Window, INotifyPropertyChanged
{
    private const uint WdaNone = 0x0;
    private const uint WdaExcludeFromCapture = 0x11;

    [DllImport("User32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    [DllImport("User32.dll")]
    private static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint dwAffinity);

    public ClavigerVaultStore Store { get; }
    public event PropertyChangedEventHandler? PropertyChanged;

    private SpinaAdaptiveLayout _layout = SpinaAdaptive.Classify(1280, 840, SpinaPosture.Flat);
    private QuickAccessWindow? _quickAccess;

    public bool IsPaneToggleVisible => !Store.IsLocked && _layout.EffectivePaneCount < 3;
    public InfoBarSeverity StatusSeverity => Store.IsErrorBanner ? InfoBarSeverity.Error : InfoBarSeverity.Success;

    public MainWindow(
        ClavigerVaultStore store,
        string? initialRoute,
        string? initialTheme,
        string? initialLocale,
        string? fixtureMode,
        string? capturePath)
    {
        Store = store;
        InitializeComponent();

        SystemBackdrop = new MicaBackdrop { Kind = MicaKind.Base };
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        Store.OwnerHwnd = hwnd;

        RootGrid.ActualThemeChanged += (_, _) => UpdateCaptionButtonColors();
        if (!string.IsNullOrWhiteSpace(initialTheme)) ApplyTheme(initialTheme);
        else UpdateCaptionButtonColors();
        SizeWindowInDips(1280, 840);
        if (AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsResizable = true;
            presenter.IsMaximizable = true;
        }

        LockedView.Initialize(Store);
        ShellView.Initialize(Store, OpenQuickAccess, () => TitleSearchBox.Text = string.Empty);
        Store.UiDispatcher = DispatcherQueue;
        Store.PropertyChanged += Store_PropertyChanged;
        Store.ThemeRequested += ApplyTheme;
        Store.CaptureProtectionChanged += ApplyCaptureProtection;
        Store.LocaleChanged += ApplyLocalization;

        Closed += (_, _) =>
        {
            Store.PropertyChanged -= Store_PropertyChanged;
            Store.ThemeRequested -= ApplyTheme;
            Store.CaptureProtectionChanged -= ApplyCaptureProtection;
            Store.LocaleChanged -= ApplyLocalization;
            _quickAccess?.Close();
            App.Kernel.Dispose();
        };

        RootGrid.Loaded += async (_, _) =>
        {
            await Store.InitializeAsync(initialRoute, initialTheme, initialLocale, fixtureMode);
            ApplyLocalization();
            SyncViewVisibility();
            if (string.Equals(initialRoute, "autofill", StringComparison.OrdinalIgnoreCase))
            {
                OpenQuickAccess();
            }
            if (!string.IsNullOrWhiteSpace(capturePath))
            {
                await Task.Delay(900);
                Close();
            }
        };
    }

    private void ApplyLocalization()
    {
        string prompt = Localizer.Get("search_placeholder", "Search vault... (Ctrl+K)");
        TitleSearchBox.PlaceholderText = prompt;
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(TitleSearchBox, prompt);
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsPaneToggleVisible)));
    }

    private void SizeWindowInDips(double dipWidth, double dipHeight)
    {
        IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        uint dpi = GetDpiForWindow(hwnd);
        double scale = dpi > 0 ? dpi / 96.0 : 1.0;
        int wantW = (int)Math.Round(dipWidth * scale);
        int wantH = (int)Math.Round(dipHeight * scale);
        var area = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary)?.WorkArea;
        if (area is RectInt32 work)
        {
            int targetW = Math.Min(wantW, Math.Max(480, work.Width - 24));
            int targetH = Math.Min(wantH, Math.Max(420, work.Height - 24));
            AppWindow.Resize(new SizeInt32(targetW, targetH));
            AppWindow.Move(new PointInt32(
                work.X + Math.Max(0, (work.Width - targetW) / 2),
                work.Y + Math.Max(0, (work.Height - targetH) / 2)));
        }
        else
        {
            AppWindow.Resize(new SizeInt32(wantW, wantH));
        }
    }

    private void ApplyTheme(string theme)
    {
        var elTheme = theme.ToLowerInvariant() switch
        {
            "light" => ElementTheme.Light,
            "dark" => ElementTheme.Dark,
            _ => ElementTheme.Default,
        };
        RootGrid.RequestedTheme = elTheme;
        UpdateCaptionButtonColors();
    }

    private void UpdateCaptionButtonColors()
    {
        if (!AppWindowTitleBar.IsCustomizationSupported()) return;
        bool dark = RootGrid.ActualTheme == ElementTheme.Dark;
        AppWindow.TitleBar.ButtonForegroundColor = dark ? Microsoft.UI.Colors.White : Microsoft.UI.Colors.Black;
        AppWindow.TitleBar.ButtonHoverForegroundColor = dark ? Microsoft.UI.Colors.White : Microsoft.UI.Colors.Black;
        AppWindow.TitleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
        AppWindow.TitleBar.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;
        AppWindow.TitleBar.ButtonInactiveForegroundColor = dark
            ? Windows.UI.Color.FromArgb(0x99, 0xFF, 0xFF, 0xFF)
            : Windows.UI.Color.FromArgb(0x99, 0x00, 0x00, 0x00);
    }

    private void ApplyCaptureProtection(bool enabled)
    {
        IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        bool ok = SetWindowDisplayAffinity(hwnd, enabled ? WdaExcludeFromCapture : WdaNone);
        if (enabled && !ok)
        {
            Store.NotifyCaptureProtectionFailed();
        }
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ClavigerVaultStore.IsLocked) or nameof(ClavigerVaultStore.Route) or nameof(ClavigerVaultStore.IsRtl))
        {
            SyncViewVisibility();
        }
        if (e.PropertyName is nameof(ClavigerVaultStore.IsErrorBanner))
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StatusSeverity)));
        }
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsPaneToggleVisible)));
    }

    private void SyncViewVisibility()
    {
        RootGrid.FlowDirection = Store.IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        bool showLocked = Store.IsLocked || Store.Route == "locked";
        LockedView.Visibility = showLocked ? Visibility.Visible : Visibility.Collapsed;
        ShellView.Visibility = showLocked ? Visibility.Collapsed : Visibility.Visible;
        TitleSearchBox.Visibility = showLocked ? Visibility.Collapsed : Visibility.Visible;
        ShellView.ApplyLayout(_layout);
        ShellView.SyncRoute(Store.Route);
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsPaneToggleVisible)));
    }

    private void RootGrid_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        _layout = SpinaAdaptive.Classify(e.NewSize.Width, e.NewSize.Height, SpinaPosture.Flat);
        ShellView.ApplyLayout(_layout);
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsPaneToggleVisible)));
    }

    private void AppTitleBar_BackRequested(TitleBar sender, object args)
    {
        _ = Store.NavigateAsync("vault");
    }

    private void AppTitleBar_PaneToggleRequested(TitleBar sender, object args)
    {
        ShellView.TogglePane();
    }

    private void TitleSearchBox_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        if (args.Reason == AutoSuggestionBoxTextChangeReason.UserInput)
        {
            _ = Store.SearchAsync(sender.Text);
        }
    }

    private void TitleSearchBox_QuerySubmitted(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args)
    {
        _ = Store.SearchAsync(sender.Text);
        if (Store.Route != "vault") _ = Store.NavigateAsync("vault");
    }

    private void StatusInfoBar_Closed(InfoBar sender, InfoBarClosedEventArgs args)
    {
        Store.DismissNotice();
    }

    private void SearchAccel_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (!Store.IsLocked)
        {
            TitleSearchBox.Focus(FocusState.Programmatic);
            args.Handled = true;
        }
    }

    private void LockAccel_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (!Store.IsLocked)
        {
            _ = Store.LockAsync();
            args.Handled = true;
        }
    }

    private void SyncAccel_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (!Store.IsLocked)
        {
            _ = Store.SyncAsync();
            args.Handled = true;
        }
    }

    private void BackAccel_Invoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (Store.CanGoBack)
        {
            _ = Store.NavigateAsync("vault");
            args.Handled = true;
        }
    }

    private void OpenQuickAccess()
    {
        if (_quickAccess is not null)
        {
            _quickAccess.Activate();
            return;
        }
        _quickAccess = new QuickAccessWindow(Store);
        _quickAccess.Closed += (_, _) => _quickAccess = null;
        _quickAccess.Activate();
    }
}
