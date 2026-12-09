using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>
/// A self-hosted server's certificate chain now ends at another root certificate than the one
/// Passw0rd remembered, so the core stopped connecting to it. That is what interception looks
/// like (a planted root certificate, a TLS-inspecting proxy); it also happens when the server's
/// administrator changes certificate authority. The user decides, with Windows Hello.
/// </summary>
internal static class ServerRootDialog
{
    private static readonly SemaphoreSlim s_one = new(1, 1);

    /// <summary>Changes the user chose "Not now" for in this run (vault id + fingerprint).</summary>
    private static readonly HashSet<string> s_declined = [];

    /// <summary>For <see cref="CoreClient.ServerRootChanged"/>: asks on the UI thread.</summary>
    public static Task<bool> AskAsync()
    {
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!App.Window.DispatcherQueue.TryEnqueue(async () =>
        {
            try
            {
                done.SetResult(await ReviewAsync(askAgain: true));
            }
#pragma warning disable CA1031 // Any failure to ask (e.g. another dialog is open) means "not now".
            catch (Exception)
#pragma warning restore CA1031
            {
                done.SetResult(false);
            }
        }))
        {
            done.SetResult(false);
        }
        return done.Task;
    }

    /// <summary>After a background sync: shows changes the user hasn't declined yet.</summary>
    public static async void OnStatusUpdated(VaultInfo info)
    {
        if (info.Kind != VaultKind.Bitwarden)
            return;
        try
        {
            await ReviewAsync(askAgain: false);
        }
#pragma warning disable CA1031 // A background check never crashes the app.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }

    /// <summary>Returns whether the user trusted at least one new root.</summary>
    private static async Task<bool> ReviewAsync(bool askAgain)
    {
        if (!await s_one.WaitAsync(0))
            return false;
        try
        {
            var trusted = false;
            foreach (var change in await App.Core.ListServerRootChangesAsync())
            {
                var key = change.VaultId + "/" + change.Fingerprint;
                if (!askAgain && s_declined.Contains(key))
                    continue;
                if (await AskOneAsync(change))
                    trusted = true;
                else
                    s_declined.Add(key);
            }
            return trusted;
        }
        finally
        {
            s_one.Release();
        }
    }

    private static async Task<bool> AskOneAsync(ServerRootChange change)
    {
        var text = new StackPanel { Spacing = 12 };
        void Add(string s, bool caption = false) => text.Children.Add(new TextBlock
        {
            Text = s,
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = true,
            Style = caption ? (Style)Application.Current.Resources["CaptionTextBlockStyle"] : null,
        });
        var previous = change.PreviousSubject.Length > 0 ? $"“{change.PreviousSubject}”" : "the one Passw0rd saw before";
        Add($"{change.Host} ({change.Account}) now presents a certificate from the root “{change.Subject}” instead of {previous}, so Passw0rd stopped connecting to it.");
        Add("This is what it looks like when someone intercepts the connection, for example a program that added its own root certificate to Windows, or a network proxy. It also happens when the server's administrator switched certificate authority. Trust the new certificate only if you know the server changed; otherwise choose Not now and ask the administrator.");
        Add("New root's key (SHA-256): " + change.Fingerprint, caption: true);
        text.Children.Add(await Dialogs.HelloNoteAsync("Trust new certificate"));
        var dialog = new ContentDialog
        {
            Title = "Server certificate changed",
            Content = new ScrollViewer { Content = text },
            PrimaryButtonText = "Trust new certificate",
            CloseButtonText = "Not now",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await Dialogs.ShowAsync(dialog) != ContentDialogResult.Primary)
            return false;
        try
        {
            await App.Core.TrustServerRootAsync(change.VaultId, App.Window.Hwnd);
            return true;
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Not trusted", ex);
            return false;
        }
    }
}
