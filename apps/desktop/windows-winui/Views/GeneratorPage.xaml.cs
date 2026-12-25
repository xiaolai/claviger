using System.ComponentModel;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;

namespace Claviger.WinUI.Views;

public sealed partial class GeneratorPage : UserControl
{
    private ClavigerVaultStore? _store;
    private bool _passphraseMode;

    public GeneratorPage()
    {
        InitializeComponent();
    }

    public void Initialize(ClavigerVaultStore store)
    {
        _store = store;
        _store.PropertyChanged += Store_PropertyChanged;
        LengthSlider.Value = _store.PasswordLength;
        WordsSlider.Value = _store.PassphraseWords;
        SymbolsSwitch.IsOn = _store.IncludeSymbols;
        RefreshOutput();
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
        int bits = _store.GeneratedEntropyBits;
        EntropyBar.Severity = bits >= 80 ? InfoBarSeverity.Success : bits >= 56 ? InfoBarSeverity.Warning : InfoBarSeverity.Error;
        EntropyBar.Title = bits >= 80 ? "Strong entropy" : bits >= 56 ? "Moderate entropy" : "Weak entropy";
        EntropyBar.Message = $"Estimated {bits} bits of cryptographic randomness";
    }

    private async void ModeBar_SelectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        _passphraseMode = sender.SelectedItem == PassphraseModeItem;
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
        int val = (int)Math.Round(e.NewValue);
        WordsValueText.Text = $"{val} words";
        _store.PassphraseWords = val;
        if (_passphraseMode) await _store.GeneratePassphraseAsync();
    }

    private async void Option_Toggled(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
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

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null || string.IsNullOrEmpty(_store.GeneratedValue)) return;
        _store.CopyProtected(_store.GeneratedValue, isSecret: true);
    }
}
