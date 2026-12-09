using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Passw0rd.App.Controls;
using Passw0rd.App.ViewModels;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Opening a Send link someone shared (from any Bitwarden server).</summary>
internal static class SendDialogs
{
    private static Brush Secondary => (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];

    private static TextBlock Caption(string text) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
        Foreground = Secondary,
    };

    private static string Host(string link) =>
        Uri.TryCreate(link.Trim(), UriKind.Absolute, out var uri) ? uri.Host : "";

    public static async Task OpenLinkAsync(string initialLink = "")
    {
        var link = new TextBox
        {
            Header = "Send link",
            PlaceholderText = "https://send.bitwarden.com/#…",
            Text = initialLink,
            MinWidth = 440,
            TextWrapping = TextWrapping.Wrap,
        };
        AutomationName(link, "Send link");
        AutomationId(link, "SendLinkBox");
        var passwordHint = new TextBlock { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        var password = new SecureInputBox { Header = "Password", Visibility = Visibility.Collapsed };
        AutomationId(password, "SendPassword");
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var result = new StackPanel { Spacing = 10, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MaxWidth = 480 };
        panel.Children.Add(new TextBlock
        {
            Text = "Paste a Send link someone shared with you. Passw0rd opens it on the server it belongs to; the link's key never leaves this device.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = Secondary,
        });
        panel.Children.Add(link);
        panel.Children.Add(passwordHint);
        panel.Children.Add(password);
        panel.Children.Add(progress);
        panel.Children.Add(error);
        panel.Children.Add(result);

        var dialog = new ContentDialog
        {
            Title = "Open a Send",
            Content = new ScrollViewer { Content = panel },
            PrimaryButtonText = "Open",
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Primary,
        };
        link.Loaded += (_, _) => link.Focus(FocusState.Programmatic);
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            // The dialog stays open to show what was received.
            args.Cancel = true;
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                var asked = password.Visibility == Visibility.Visible;
                var received = await App.Core.OpenSendLinkAsync(link.Text.Trim(), asked && password.Length > 0 ? password.Buffer : null);
                if (received.PasswordRequired)
                {
                    passwordHint.Text = received.WrongPassword
                        ? "That password is not right. Check it with the sender and try again."
                        : "This Send is protected with a password. Ask the sender for it.";
                    passwordHint.Visibility = Visibility.Visible;
                    password.Visibility = Visibility.Visible;
                    password.Clear();
                    password.Focus(FocusState.Programmatic);
                    return;
                }
                password.Clear();
                link.IsReadOnly = true;
                passwordHint.Visibility = Visibility.Collapsed;
                password.Visibility = Visibility.Collapsed;
                dialog.PrimaryButtonText = "";
                Show(result, received, Host(link.Text));
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
            }
            finally
            {
                progress.Visibility = Visibility.Collapsed;
                dialog.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        await Dialogs.ShowAsync(dialog);
        password.Clear();
    }

    private static void AutomationName(DependencyObject element, string name) =>
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(element, name);

    /// <summary>For UI tests; unlike a name, it leaves the element's text readable.</summary>
    private static void AutomationId(DependencyObject element, string id) =>
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetAutomationId(element, id);

    /// <summary>Fills the dialog with the received Send.</summary>
    private static void Show(StackPanel result, ReceivedSend received, string host)
    {
        result.Children.Clear();
        result.Visibility = Visibility.Visible;
        var title = new TextBlock
        {
            Text = received.Name,
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"],
        };
        AutomationId(title, "ReceivedName");
        result.Children.Add(title);
        var from = received.Creator.Length > 0 ? $"Shared by {received.Creator}" : "The sender chose to hide their e-mail address";
        result.Children.Add(Caption(host.Length > 0 ? $"{from} · from {host}" : from));

        if (received.Type == SendType.Text)
            result.Children.Add(TextView(received));
        else
            result.Children.Add(FileView(received));

        if (received.ExpirationDate != 0)
            result.Children.Add(Caption("Available until " + SendFormat.Date(received.ExpirationDate)));
    }

    private static Grid TextView(ReceivedSend received)
    {
        var revealed = !received.HideText;
        var text = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = false,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
        };
        AutomationId(text, "ReceivedText");
        void Render() => text.Text = revealed ? received.Text : new string('•', Math.Min(received.Text.Length, 24));
        Render();
        var reveal = new Button { Style = (Style)Application.Current.Resources["SubtleButtonStyle"] };
        void Glyph()
        {
            reveal.Content = new FontIcon { Glyph = revealed ? "\uED1A" : "\uE7B3", FontSize = 14 };
            ToolTipService.SetToolTip(reveal, revealed ? "Hide text" : "Show text");
            AutomationName(reveal, revealed ? "Hide text" : "Show text");
        }
        Glyph();
        reveal.Click += (_, _) => { revealed = !revealed; Render(); Glyph(); };
        var copy = new Button
        {
            Style = (Style)Application.Current.Resources["SubtleButtonStyle"],
            Content = new FontIcon { Glyph = "\uE8C8", FontSize = 14 },
        };
        ToolTipService.SetToolTip(copy, "Copy");
        AutomationName(copy, "Copy text");
        copy.Click += async (_, _) =>
        {
            try
            {
                await App.Core.CopyTextAsync(received.Text, App.Window.Hwnd, (uint)App.Settings.Current.ClipboardClearSeconds, sensitive: true);
            }
            catch (CoreException)
            {
                // The clipboard was busy; the user can try again.
            }
        };
        var grid = new Grid { ColumnSpacing = 4 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var card = new Border { Style = (Style)Application.Current.Resources["CardBorderStyle"], Child = text };
        grid.Children.Add(card);
        Grid.SetColumn(reveal, 1);
        Grid.SetColumn(copy, 2);
        reveal.VerticalAlignment = VerticalAlignment.Top;
        copy.VerticalAlignment = VerticalAlignment.Top;
        grid.Children.Add(reveal);
        grid.Children.Add(copy);
        return grid;
    }

    private static StackPanel FileView(ReceivedSend received)
    {
        var panel = new StackPanel { Spacing = 8 };
        var name = new TextBlock { Text = $"{received.FileName} ({SendFormat.Size(received.FileSize)})", TextWrapping = TextWrapping.Wrap };
        AutomationId(name, "ReceivedFile");
        panel.Children.Add(name);
        var save = new Button { Content = "Save file…", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        var status = Caption("Saving the file counts as one access.");
        save.Click += async (_, _) =>
        {
            var path = await FilePickers.SaveFileAsync(received.FileName);
            if (path is null)
                return;
            save.IsEnabled = false;
            status.Text = "Downloading…";
            try
            {
                await App.Core.SaveReceivedSendFileAsync(received.ReceiptId, path);
                status.Text = "Saved to " + path;
            }
            catch (CoreException ex)
            {
                status.Text = Dialogs.Describe(ex);
            }
            finally
            {
                save.IsEnabled = true;
            }
        };
        panel.Children.Add(save);
        panel.Children.Add(status);
        return panel;
    }
}
