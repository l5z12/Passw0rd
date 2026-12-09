using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Passw0rd.App.Services;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>
/// Asks whether a program may use an SSH key. A small always-on-top window of its own, so it
/// shows even while a dialog is open in the main window or Passw0rd is minimized. With Windows
/// Hello set up, the core asks Hello to confirm after Allow; the window stays open meanwhile, since
/// it owns the Hello prompt.
/// </summary>
internal sealed partial class SshApprovalWindow : Window
{
    private readonly SshRequestEvent _request;
    private readonly TextBlock _status;
    private readonly StackPanel _buttons;
    private bool _answered;
    private bool _closed;

    private SshApprovalWindow(SshRequestEvent request)
    {
        _request = request;
        Title = "Passw0rd · SSH key";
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

        var program = string.IsNullOrEmpty(request.Client) ? $"Process {request.ClientPid}" : Path.GetFileName(request.Client);
        var panel = new StackPanel { Spacing = 12, Padding = new Thickness(24) };
        panel.Children.Add(new TextBlock { Text = "Use SSH key?", Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"] });
        // OpenSSH 8.9+ proves which server it signs in to; older programs don't say.
        var place = request.Server.Length == 0
            ? ""
            : $" to {request.Server} as {request.User}" + (request.ForwardedThrough.Length > 0 ? $", through {request.ForwardedThrough}," : "");
        panel.Children.Add(new TextBlock
        {
            Text = $"{program} wants to sign in{place} with \"{request.KeyName}\" from {request.VaultName}.",
            TextWrapping = TextWrapping.Wrap,
        });
        if (request.Server.Length == 0)
        {
            panel.Children.Add(new TextBlock
            {
                Text = "The program doesn't say which server it signs in to.",
                TextWrapping = TextWrapping.Wrap,
                Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
                Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
            });
        }
        panel.Children.Add(new TextBlock
        {
            Text = (string.IsNullOrEmpty(request.Client) ? "" : request.Client + "\n") + request.Fingerprint,
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
            IsTextSelectionEnabled = true,
        });
        // With Hello, the core asks Windows Hello to confirm after Allow (another program could
        // press the button, but can't pass Hello). Without it, say what that means.
        _status = new TextBlock
        {
            Text = request.WindowsHello
                ? "After you choose Allow, Windows Hello asks you to confirm."
                : "Windows Hello isn't set up on this PC, so another program running as you could press Allow. Set up Windows Hello to protect your SSH keys.",
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Brush)Application.Current.Resources[request.WindowsHello ? "TextFillColorSecondaryBrush" : "SystemFillColorCautionBrush"],
        };
        panel.Children.Add(_status);
        _buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right };
        var deny = new Button { Content = "Deny" };
        var remember = new Button { Content = "Allow for 15 minutes" };
        var allow = new Button { Content = "Allow", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        deny.Click += async (_, _) => await AnswerAsync(false, 0);
        remember.Click += async (_, _) => await AnswerAsync(true, 15);
        allow.Click += async (_, _) => await AnswerAsync(true, 0);
        _buttons.Children.Add(deny);
        // Keys set to confirm every use (KeeAgent's setting) are never approved for a while.
        if (!request.AlwaysAsk)
            _buttons.Children.Add(remember);
        _buttons.Children.Add(allow);
        panel.Children.Add(_buttons);
        PromptWindowLayout.SetContent(this, panel, width: 440);
        ThemeService.ApplyTo(this);
        App.Vaults.PromptExpired += OnPromptExpired;
        Closed += async (_, _) =>
        {
            _closed = true;
            App.Vaults.PromptExpired -= OnPromptExpired;
            if (!_answered)
                await AnswerAsync(false, 0, close: false);
        };
    }

    /// <summary>The agent stopped waiting (ssh has given up): Allow would do nothing now.</summary>
    private void OnPromptExpired(object? sender, string requestId)
    {
        if (requestId != _request.RequestId || _answered)
            return;
        _answered = true;
        Close();
    }

    private nint Hwnd => WinRT.Interop.WindowNative.GetWindowHandle(this);

    public static void Show(SshRequestEvent request)
    {
        new SshApprovalWindow(request).Activate();
    }

    private async Task AnswerAsync(bool approve, uint minutes, bool close = true)
    {
        if (_answered)
            return;
        _answered = true;
        if (approve && _request.WindowsHello)
        {
            foreach (var b in _buttons.Children.OfType<Button>())
                b.IsEnabled = false;
            _status.Text = "Confirm with Windows Hello…";
        }
        try
        {
            await App.Core.AnswerSshRequestAsync(_request.RequestId, approve, minutes, _closed ? 0 : Hwnd);
        }
        catch (Passw0rd.Core.CoreException ex) when (approve && !_closed && ex.Code is not ErrorCode.Cancelled)
        {
            // Hello failed, so the core denied the request; say why instead of vanishing.
            _status.Text = $"Denied: {ex.Message}";
            _status.Foreground = (Brush)Application.Current.Resources["SystemFillColorCriticalBrush"];
            var ok = new Button { Content = "Close" };
            ok.Click += (_, _) => Close();
            _buttons.Children.Clear();
            _buttons.Children.Add(ok);
            return;
        }
        catch (Passw0rd.Core.CoreException)
        {
            // Hello was cancelled, the request timed out or the agent stopped; it is denied.
        }
        if (close && !_closed)
            Close();
    }
}
