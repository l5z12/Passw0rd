using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

internal static class Dialogs
{
    /// <summary>Dialogs shown by <see cref="ShowAsync"/> and not closed yet (UI thread only).</summary>
    private static int s_open;

    /// <summary>Completes when the last open dialog closes, for <see cref="NoticeAsync"/>.</summary>
    private static TaskCompletionSource? s_allClosed;

    /// <summary>Whether a modal <see cref="ContentDialog"/> is currently open.</summary>
    public static bool IsOpen => s_open > 0;

    /// <summary>Raised on the UI thread when the last open dialog closes.</summary>
    public static event EventHandler? AllClosed;

    /// <summary>
    /// Shows a dialog over the main window with the modern style. WinUI shows one ContentDialog
    /// at a time: while another is open this throws a COMException.
    /// </summary>
    public static async Task<ContentDialogResult> ShowAsync(ContentDialog dialog)
    {
        dialog.XamlRoot = App.Window.Content.XamlRoot;
        dialog.Style = (Style)Application.Current.Resources["DefaultContentDialogStyle"];
        dialog.RequestedTheme = ((FrameworkElement)App.Window.Content).RequestedTheme;
        s_open++;
        try
        {
            return await dialog.ShowAsync();
        }
        finally
        {
            if (--s_open == 0)
            {
                if (s_allClosed is { } closed)
                {
                    s_allClosed = null;
                    closed.SetResult();
                }
                AllClosed?.Invoke(null, EventArgs.Empty);
            }
        }
    }

    /// <summary>
    /// A message from the background (logged out by the server): shown once no other dialog is
    /// open, since it can arrive while one is, such as the one whose action caused it.
    /// </summary>
    public static async Task NoticeAsync(string title, string message)
    {
        while (s_open > 0)
        {
            s_allClosed ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await s_allClosed.Task;
        }
        try
        {
            await InfoAsync(title, message);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // A dialog opened outside ShowAsync (none should): the message is lost, not the app.
        }
    }

    /// <summary>
    /// A caption for approval dialogs: with Windows Hello set up, the core asks Hello after
    /// <paramref name="button"/> (another program could press it, but can't pass Hello); without
    /// it, a caution that the click alone approves.
    /// </summary>
    public static async Task<TextBlock> HelloNoteAsync(string button)
    {
        var confirms = false;
        try
        {
            confirms = (await App.Core.GetHelloStatusAsync()).ConfirmsApprovals;
        }
        catch (CoreException)
        {
            // Unknown: say nothing reassuring.
        }
        return HelloNote(button, confirms);
    }

    public static TextBlock HelloNote(string button, bool confirms) => new()
    {
        Text = confirms
            ? $"After you choose {button}, Windows Hello asks you to confirm."
            : $"Windows Hello isn't set up on this PC, so another program running as you could press {button}.",
        TextWrapping = TextWrapping.Wrap,
        Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
        Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources[confirms ? "TextFillColorSecondaryBrush" : "SystemFillColorCautionBrush"],
    };

    public static async Task<bool> ConfirmAsync(string title, string message, string confirm, bool destructive = false)
    {
        var dialog = new ContentDialog
        {
            Title = title,
            Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
            PrimaryButtonText = confirm,
            CloseButtonText = "Cancel",
            DefaultButton = destructive ? ContentDialogButton.Close : ContentDialogButton.Primary,
        };
        return await ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    /// <summary>Two ways to go on, or Cancel (<see cref="ContentDialogResult.None"/>).</summary>
    public static async Task<ContentDialogResult> ChooseAsync(string title, string message, string primary, string secondary)
    {
        var dialog = new ContentDialog
        {
            Title = title,
            Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
            PrimaryButtonText = primary,
            SecondaryButtonText = secondary,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        return await ShowAsync(dialog);
    }

    public static async Task<string?> PromptAsync(string title, string label, string initial = "", string confirm = "Save")
    {
        var box = new TextBox { Header = label, Text = initial, MinWidth = 320 };
        var dialog = new ContentDialog
        {
            Title = title,
            Content = box,
            PrimaryButtonText = confirm,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        box.Loaded += (_, _) => { box.Focus(FocusState.Programmatic); box.SelectAll(); };
        return await ShowAsync(dialog) == ContentDialogResult.Primary ? box.Text : null;
    }

    public static async Task InfoAsync(string title, string message)
    {
        var dialog = new ContentDialog
        {
            Title = title,
            Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
            CloseButtonText = "OK",
        };
        await ShowAsync(dialog);
    }

    public static async Task ErrorAsync(string title, Exception ex)
    {
        // The user was just asked about the copy and reveal limit and said no (SecretLimitDialog).
        if (ex is CoreException { Code: ErrorCode.SecretLimit })
            return;
        var dialog = new ContentDialog
        {
            Title = title,
            Content = new TextBlock { Text = Describe(ex), TextWrapping = TextWrapping.Wrap },
            CloseButtonText = "OK",
        };
        await ShowAsync(dialog);
    }

    /// <summary>A user-facing sentence for a core error.</summary>
    public static string Describe(Exception ex) => ex switch
    {
        CoreException { Code: ErrorCode.AuthenticationFailed } => "That didn't work. Check what you typed and try again.",
        CoreException { Code: ErrorCode.PinDisabled } => "Too many wrong PIN attempts. PIN unlock was turned off; use your master password.",
        CoreException { Code: ErrorCode.Cancelled } => "Cancelled.",
        CoreException { Code: ErrorCode.Network } c => "Can't reach the server. Check your connection and try again. (" + c.Message + ")",
        CoreException { Code: ErrorCode.LoggedOut } => "Your session ended. Log in again.",
        CoreException c when !string.IsNullOrWhiteSpace(c.Message) => Capitalize(c.Message),
        _ => ex.Message,
    };

    private static string Capitalize(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..] + (s.EndsWith('.') ? "" : ".");
}
