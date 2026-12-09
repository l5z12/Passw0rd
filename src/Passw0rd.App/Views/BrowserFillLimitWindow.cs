using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Passw0rd.App.Services;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>
/// The browser asked for more different logins in a short time than people fill by hand: another
/// program could be using a stolen copy of the extension's key. The fill waits until the user
/// allows more here; with Windows Hello set up, the core asks Hello after Allow (the window owns
/// that prompt, so it stays open meanwhile).
/// </summary>
internal sealed partial class BrowserFillLimitWindow : Window
{
    private readonly BrowserFillLimitEvent _request;
    private readonly TextBlock _status;
    private readonly StackPanel _buttons;
    private bool _answered;
    private bool _closed;

    private BrowserFillLimitWindow(BrowserFillLimitEvent request)
    {
        _request = request;
        Title = "Passw0rd · Browser";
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

        var panel = new StackPanel { Spacing = 12, Padding = new Thickness(24) };
        panel.Children.Add(new TextBlock { Text = "Fill more passwords?", Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"] });
        panel.Children.Add(new TextBlock
        {
            Text = $"{request.Browser} asked for {request.Recent + 1} different logins in 10 minutes ({request.Today} today), now \"{request.ItemName}\".",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(new TextBlock
        {
            Text = "If you aren't filling logins one after another right now, choose Don't allow: another program may be collecting your passwords through the browser connection.",
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        });
        _status = new TextBlock
        {
            Text = request.WindowsHello
                ? "After you choose Allow, Windows Hello asks you to confirm."
                : "Windows Hello isn't set up on this PC, so another program running as you could press Allow.",
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Brush)Application.Current.Resources[request.WindowsHello ? "TextFillColorSecondaryBrush" : "SystemFillColorCautionBrush"],
        };
        panel.Children.Add(_status);
        _buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right };
        var deny = new Button { Content = "Don't allow" };
        var allow = new Button { Content = "Allow", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        deny.Click += async (_, _) => await AnswerAsync(false);
        allow.Click += async (_, _) => await AnswerAsync(true);
        _buttons.Children.Add(deny);
        _buttons.Children.Add(allow);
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

    /// <summary>The fill stopped waiting: Allow would do nothing now.</summary>
    private void OnPromptExpired(object? sender, string requestId)
    {
        if (requestId != _request.RequestId || _answered)
            return;
        _answered = true;
        Close();
    }

    private nint Hwnd => WinRT.Interop.WindowNative.GetWindowHandle(this);

    public static void Show(BrowserFillLimitEvent request)
    {
        new BrowserFillLimitWindow(request).Activate();
    }

    private async Task AnswerAsync(bool allow, bool close = true)
    {
        if (_answered)
            return;
        _answered = true;
        if (allow && _request.WindowsHello)
        {
            foreach (var b in _buttons.Children.OfType<Button>())
                b.IsEnabled = false;
            _status.Text = "Confirm with Windows Hello…";
        }
        try
        {
            await App.Core.AnswerBrowserFillLimitAsync(_request.RequestId, allow, _closed ? 0 : Hwnd);
        }
        catch (Passw0rd.Core.CoreException ex) when (allow && !_closed && ex.Code is not ErrorCode.Cancelled)
        {
            _status.Text = $"Not allowed: {ex.Message}";
            _status.Foreground = (Brush)Application.Current.Resources["SystemFillColorCriticalBrush"];
            var ok = new Button { Content = "Close" };
            ok.Click += (_, _) => Close();
            _buttons.Children.Clear();
            _buttons.Children.Add(ok);
            return;
        }
        catch (Passw0rd.Core.CoreException)
        {
            // Hello was cancelled, the fill timed out or browser integration stopped.
        }
        if (close && !_closed)
            Close();
    }
}
