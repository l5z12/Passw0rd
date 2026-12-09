using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Passw0rd.App.ViewModels;
using Windows.UI;

namespace Passw0rd.App.Views;

public sealed partial class GeneratorPage : Page
{
    private static readonly Windows.UI.ViewManagement.AccessibilitySettings s_accessibility = new();

    public GeneratorPage()
    {
        InitializeComponent();
        ViewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(GeneratorViewModel.Value) or nameof(GeneratorViewModel.KindIndex))
                RenderValue();
        };
        ActualThemeChanged += (_, _) => RenderValue();
    }

    public GeneratorViewModel ViewModel { get; } = new();

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        App.Vaults.StatusUpdated += OnStatusUpdated;
        await ViewModel.GenerateAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        App.Vaults.StatusUpdated -= OnStatusUpdated;
    }

    /// <summary>A sync can bring a new organization generator policy: follow it at once.</summary>
    private async void OnStatusUpdated(object? sender, Passw0rd.Core.Protocol.VaultInfo info)
    {
        if (info.Id == App.Vaults.Current?.Id && ViewModel.RefreshPolicy())
            await ViewModel.GenerateAsync();
    }

    /// <summary>
    /// Shows the value with digits and symbols in their own colours, so 0/O and 1/l/| are easier to
    /// tell apart when typing it somewhere. Plain text for usernames and in high contrast.
    /// </summary>
    private void RenderValue()
    {
        var value = ViewModel.Value;
        GeneratedValue.Inlines.Clear();
        AutomationProperties.SetName(GeneratedValue, value);
        if (ViewModel.IsUsername || s_accessibility.HighContrast)
        {
            GeneratedValue.Inlines.Add(new Run { Text = value });
            return;
        }
        var dark = ActualTheme == ElementTheme.Dark;
        var digitBrush = new SolidColorBrush(dark ? Color.FromArgb(255, 0x6C, 0xB8, 0xF6) : Color.FromArgb(255, 0x0F, 0x6C, 0xBD));
        var symbolBrush = new SolidColorBrush(dark ? Color.FromArgb(255, 0xFF, 0x99, 0xA4) : Color.FromArgb(255, 0xC4, 0x2B, 0x1C));
        var start = 0;
        while (start < value.Length)
        {
            var kind = KindOf(value[start]);
            var end = start + 1;
            while (end < value.Length && KindOf(value[end]) == kind)
                end++;
            var run = new Run { Text = value[start..end] };
            if (kind == 1)
                run.Foreground = digitBrush;
            else if (kind == 2)
                run.Foreground = symbolBrush;
            GeneratedValue.Inlines.Add(run);
            start = end;
        }
    }

    /// <summary>0 letters, 1 digits, 2 everything else.</summary>
    private static int KindOf(char c) => char.IsAsciiDigit(c) ? 1 : char.IsLetter(c) ? 0 : 2;
}
