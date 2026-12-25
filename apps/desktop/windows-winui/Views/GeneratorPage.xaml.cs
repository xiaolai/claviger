using System.ComponentModel;
using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;

namespace Claviger.WinUI.Views;

public sealed partial class GeneratorPage : UserControl
{
    private ClavigerVaultStore? _store;
    private bool _passphraseMode;
    private bool _guardingSwitches;

    public GeneratorPage()
    {
        InitializeComponent();
    }

    public void Initialize(ClavigerVaultStore store)
    {
        _store = store;
        _store.PropertyChanged += Store_PropertyChanged;
        _store.SessionCleared += () =>
        {
            OutputText.Text = string.Empty;
            EntropyBar.Severity = InfoBarSeverity.Informational;
            EntropyBar.Title = "Cleared";
            EntropyBar.Message = "Vault locked — generated secret wiped.";
        };
        _store.LocaleChanged += ApplyLocalization;
        LengthSlider.Value = _store.PasswordLength;
        WordsSlider.Value = Math.Clamp(_store.PassphraseWords, 4, 12);
        SymbolsSwitch.IsOn = _store.IncludeSymbols;
        ApplyLocalization();
        RefreshOutput();
    }

    private void ApplyLocalization()
    {
        GenTitleText.Text = Localizer.Get("generator_title", "Password & Passphrase Generator");
        PasswordModeItem.Text = Localizer.Get("generator_password", "Password");
        PassphraseModeItem.Text = Localizer.Get("generator_passphrase", "Passphrase");
        LengthLabel.Text = Localizer.Get("generator_length", "Length");
        WordsLabel.Text = Localizer.Get("generator_words", "Word count");
        UpperSwitch.Header = Localizer.Get("generator_uppercase", "Uppercase (A-Z)");
        LowerSwitch.Header = Localizer.Get("generator_lowercase", "Lowercase (a-z)");
        DigitsSwitch.Header = Localizer.Get("generator_digits", "Digits (0-9)");
        SymbolsSwitch.Header = Localizer.Get("generator_symbols", "Symbols (!@#$)");
        ToolTipService.SetToolTip(RegenBtn, Localizer.Get("generator_regenerate", "Regenerate"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(RegenBtn, Localizer.Get("generator_regenerate", "Regenerate"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(CopyBtn, Localizer.Get("generator_copy", "Copy generated secret"));
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ClavigerVaultStore.GeneratedValue) or nameof(ClavigerVaultStore.GeneratedEntropyBits))
        {
            RefreshOutput();
        }
    }

    private void RefreshOutput()
    {
        if (_store is null) return;
        OutputText.Text = _store.GeneratedValue;
        if (string.IsNullOrEmpty(_store.GeneratedValue))
        {
            EntropyBar.Severity = InfoBarSeverity.Informational;
            EntropyBar.Title = "No secret generated";
            EntropyBar.Message = "Select at least one character class and regenerate.";
            return;
        }
        int bits = _store.GeneratedEntropyBits;
        EntropyBar.Severity = bits >= 80 ? InfoBarSeverity.Success : bits >= 56 ? InfoBarSeverity.Warning : InfoBarSeverity.Error;
        EntropyBar.Title = bits >= 80 ? "Strong entropy" : bits >= 56 ? "Moderate entropy" : "Weak entropy";
        EntropyBar.Message = $"Estimated {bits} bits of cryptographic randomness";
    }

    private async void ModeBar_SelectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        _passphraseMode = sender.SelectedItem == PassphraseModeItem;
        if (_store is not null) _store.PassphraseMode = _passphraseMode;
        PasswordOptionsCard.Visibility = _passphraseMode ? Visibility.Collapsed : Visibility.Visible;
        PassphraseOptionsCard.Visibility = _passphraseMode ? Visibility.Visible : Visibility.Collapsed;
        await RegenerateAsync();
    }

    private async void LengthSlider_ValueChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (_store is null) return;
        int val = (int)Math.Round(e.NewValue);
        LengthValueText.Text = $"{val} characters";
        _store.PasswordLength = val;
        if (!_passphraseMode) await _store.GeneratePasswordAsync();
    }

    private async void WordsSlider_ValueChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (_store is null) return;
        int val = Math.Clamp((int)Math.Round(e.NewValue), 4, 12);
        WordsValueText.Text = $"{val} words";
        _store.PassphraseWords = val;
        if (_passphraseMode) await _store.GeneratePassphraseAsync();
    }

    private async void Option_Toggled(object sender, RoutedEventArgs e)
    {
        if (_guardingSwitches || _store is null) return;
        // Never allow disabling every character class (avoids silently generating excluded characters).
        if (!UpperSwitch.IsOn && !LowerSwitch.IsOn && !DigitsSwitch.IsOn && !SymbolsSwitch.IsOn && sender is ToggleSwitch ts)
        {
            _guardingSwitches = true;
            try { ts.IsOn = true; }
            finally { _guardingSwitches = false; }
            return;
        }
        _store.IncludeUppercase = UpperSwitch.IsOn;
        _store.IncludeLowercase = LowerSwitch.IsOn;
        _store.IncludeDigits = DigitsSwitch.IsOn;
        _store.IncludeSymbols = SymbolsSwitch.IsOn;
        if (!_passphraseMode) await _store.GeneratePasswordAsync();
    }

    private async void Regenerate_Click(object sender, RoutedEventArgs e) => await RegenerateAsync();

    private async Task RegenerateAsync()
    {
        if (_store is null) return;
        if (_passphraseMode) await _store.GeneratePassphraseAsync();
        else await _store.GeneratePasswordAsync();
    }

    private async void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null || string.IsNullOrEmpty(_store.GeneratedValue)) return;
        await _store.CopyProtectedAsync(_store.GeneratedValue, isSecret: true);
    }
}
