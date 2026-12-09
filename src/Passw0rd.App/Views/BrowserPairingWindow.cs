using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Passw0rd.App.Services;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>
/// Asks whether a browser extension may connect. The user compares the code with the one the
/// extension shows: a different code means something else is in between. With Windows Hello set
/// up, the core then asks Hello to confirm and sign the pairing; the window stays open meanwhile,
/// since it owns the Hello prompt.
/// </summary>
internal sealed partial class BrowserPairingWindow : Window
{
    private readonly BrowserPairingEvent _request;
    private readonly TextBlock _status;
    private readonly StackPanel _buttons;
    private bool _answered;
    private bool _closed;

    private BrowserPairingWindow(BrowserPairingEvent request)
    {
        _request = request;
        Title = "Passw0rd · Pair browser";
        AppWindow.SetIcon("Assets/AppIcon.ico");
        if (AppWindow.Presenter is OverlappedPresenter p)
        {
            p.IsAlwaysOnTop = true;
            p.IsMaximizable = false;
            p.IsMinimizable = false;
            p.IsResizable = false;
        }
        CaptureProtection.Apply(this, App.Settings.Current.CaptureProtection);
        SystemBackdrop = new MicaBackdrop();

        var browser = string.IsNullOrWhiteSpace(request.Name) ? "A browser" : request.Name;
        var panel = new StackPanel { Spacing = 12, Padding = new Thickness(24) };
        panel.Children.Add(new TextBlock { Text = "Pair browser?", Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"] });
        panel.Children.Add(new TextBlock
        {
            Text = $"{browser} wants to fill logins from your unlocked vaults with the Passw0rd extension. Pair only if the extension shows this code:",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(new TextBlock
        {
            Text = request.Code,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 22,
            HorizontalAlignment = HorizontalAlignment.Center,
            IsTextSelectionEnabled = true,
        });
        if (request.Origin.Length > 0)
        {
            panel.Children.Add(new TextBlock
            {
                Text = request.Origin,
                TextWrapping = TextWrapping.Wrap,
                Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
                Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
                IsTextSelectionEnabled = true,
            });
        }
        // With Hello, the core asks Windows Hello to confirm after "Pair" (another program could
        // press the button, but can't pass Hello). Without it, say what that means.
        _status = new TextBlock
        {
            Text = request.WindowsHello
                ? "After you choose Pair, Windows Hello asks you to confirm."
                : "Windows Hello isn't set up on this PC, so another program running as you could press Pair. Set up Windows Hello to protect pairing.",
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Brush)Application.Current.Resources[request.WindowsHello ? "TextFillColorSecondaryBrush" : "SystemFillColorCautionBrush"],
        };
        panel.Children.Add(_status);
        _buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right };
        var deny = new Button { Content = "Don't pair" };
        var pair = new Button { Content = "Pair", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        deny.Click += async (_, _) => await AnswerAsync(false);
        pair.Click += async (_, _) => await AnswerAsync(true);
        _buttons.Children.Add(deny);
        _buttons.Children.Add(pair);
        panel.Children.Add(_buttons);
        PromptWindowLayout.SetContent(this, panel, width: 460);
        ThemeService.ApplyTo(this);
        App.Vaults.PromptExpired += OnPromptExpired;
        Closed += async (_, _) =>
        {
            _closed = true;
            App.Vaults.PromptExpired -= OnPromptExpired;
            if (!_answered)
                await AnswerAsync(false, close: false);
        };
    }

    /// <summary>The extension stopped waiting: Pair would do nothing now.</summary>
    private void OnPromptExpired(object? sender, string requestId)
    {
        if (requestId != _request.RequestId || _answered)
            return;
        _answered = true;
        Close();
    }

    private nint Hwnd => WinRT.Interop.WindowNative.GetWindowHandle(this);

    public static void Show(BrowserPairingEvent request)
        => new BrowserPairingWindow(request).Activate();

    private async Task AnswerAsync(bool approve, bool close = true)
    {
        if (_answered)
            return;
        _answered = true;
        if (approve && _request.WindowsHello)
        {
            // Windows doesn't let a Hello signing prompt say what it is for, so the window under
            // it does.
            foreach (var b in _buttons.Children.OfType<Button>())
                b.IsEnabled = false;
            var browser = string.IsNullOrWhiteSpace(_request.Name) ? "the browser" : _request.Name;
            _status.Text = $"Confirm with Windows Hello to pair {browser}…";
        }
        try
        {
            await App.Core.AnswerBrowserPairingAsync(_request.RequestId, approve, _closed ? 0 : Hwnd);
        }
        catch (Passw0rd.Core.CoreException ex) when (approve && !_closed && ex.Code is not ErrorCode.Cancelled)
        {
            // Hello failed, so the browser stays unpaired; say why instead of vanishing.
            _status.Text = $"Not paired: {ex.Message}";
            _status.Foreground = (Brush)Application.Current.Resources["SystemFillColorCriticalBrush"];
            var ok = new Button { Content = "Close" };
            ok.Click += (_, _) => Close();
            _buttons.Children.Clear();
            _buttons.Children.Add(ok);
            return;
        }
        catch (Passw0rd.Core.CoreException)
        {
            // Hello was cancelled, the request timed out or integration was turned off.
        }
        if (close && !_closed)
            Close();
    }
}
