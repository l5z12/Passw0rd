using System.Globalization;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>
/// Approving logins from other devices (Bitwarden "log in with device"). The core keeps the public
/// key of every request it lists, so approving encrypts the account key to the request whose
/// fingerprint phrase the user compared here.
/// </summary>
internal static class LoginRequestDialogs
{
    private static bool s_reviewing;
    /// <summary>An automatic check that arrived while another review was running.</summary>
    private static string? s_rerun;
    /// <summary>Accounts whose live updates are connected (checked when they connect).</summary>
    private static readonly HashSet<string> s_live = [];
    /// <summary>Unlocked accounts already checked since they were unlocked.</summary>
    private static readonly HashSet<string> s_checked = [];
    /// <summary>Requests the user put off ("Later"); automatic checks skip them.</summary>
    private static readonly HashSet<string> s_deferred = [];

    /// <summary>A pushed request (live updates).</summary>
    public static void OnRequested(string vaultId) => Automatic(vaultId);

    /// <summary>
    /// Checks each account once after it is unlocked, for requests made while it was locked or
    /// the app was closed (pushes reach only running, unlocked accounts).
    /// </summary>
    public static void OnVaultsChanged()
    {
        s_checked.RemoveWhere(id => !App.Vaults.Vaults.Any(v => v.Id == id && v.Unlocked));
        foreach (var v in App.Vaults.Vaults.Where(v => v.Kind == VaultKind.Bitwarden && v.Unlocked).ToList())
        {
            if (s_checked.Add(v.Id))
                Automatic(v.Id);
        }
    }

    /// <summary>
    /// Checks again whenever live updates (re)connect: a request made while they were down
    /// (right after unlocking, or during a network drop) was not pushed.
    /// </summary>
    public static void OnStatusUpdated(VaultInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        if (!info.LiveUpdates || !info.Unlocked)
        {
            s_live.Remove(info.Id);
            return;
        }
        if (s_live.Add(info.Id))
            Automatic(info.Id);
    }

    private static void Automatic(string vaultId)
    {
        if (!App.Settings.Current.ApproveLoginRequests)
            return;
        if (s_reviewing)
        {
            s_rerun = vaultId;
            return;
        }
        _ = ReviewAsync(vaultId, quiet: true);
    }

    private static Brush Secondary => (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];

    /// <summary>
    /// Shows the account's pending requests one by one. Quiet (automatic): no message when there
    /// are none, and requests put off with "Later" are skipped.
    /// </summary>
    public static async Task ReviewAsync(string vaultId, bool quiet)
    {
        if (s_reviewing)
            return;
        s_reviewing = true;
        try
        {
            var account = App.Vaults.Vaults.FirstOrDefault(v => v.Id == vaultId);
            if (account is not { Kind: VaultKind.Bitwarden, Unlocked: true })
                return;
            LoginRequestList list;
            try
            {
                list = await App.Core.ListLoginRequestsAsync(vaultId);
            }
            catch (CoreException ex)
            {
                if (!quiet)
                    await Dialogs.ErrorAsync("Couldn't check for login requests", ex);
                return;
            }
            var requests = list.Requests.Where(r => !quiet || !s_deferred.Contains(r.Id)).ToList();
            if (requests.Count == 0)
            {
                if (!quiet)
                    await Dialogs.InfoAsync("No login requests", "No device is waiting for approval.");
                return;
            }
            foreach (var request in requests)
            {
                if (!await AskAsync(vaultId, account.AccountEmail, request, list.WindowsHello))
                    break;
            }
        }
        finally
        {
            s_reviewing = false;
            if (s_rerun is { } again)
            {
                s_rerun = null;
                _ = ReviewAsync(again, quiet: true);
            }
        }
    }

    /// <summary>Returns false to stop reviewing (the user chose Later, or another dialog was open).</summary>
    private static async Task<bool> AskAsync(string vaultId, string email, LoginRequestInfo request, bool windowsHello)
    {
        var left = TimeSpan.FromMilliseconds(request.Expires - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        if (request.Expires > 0 && left <= TimeSpan.Zero)
            return true;
        var panel = new StackPanel { Spacing = 12, MaxWidth = 460 };
        panel.Children.Add(new TextBlock
        {
            Text = $"A device is asking to log in to {email}. Approve only if you are logging in on that device yourself right now.",
            TextWrapping = TextWrapping.Wrap,
        });
        var details = new Grid { ColumnSpacing = 16, RowSpacing = 4 };
        details.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        details.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        AddDetail(details, "Device", request.Device.Length > 0 ? request.Device : "Unknown");
        AddDetail(details, "IP address", request.IpAddress.Length > 0 ? request.IpAddress : "Unknown");
        AddDetail(details, "Requested", Age(request.Created));
        panel.Children.Add(details);
        panel.Children.Add(new TextBlock { Text = "Fingerprint phrase", FontWeight = FontWeights.SemiBold });
        var phrase = new TextBlock
        {
            Text = string.Join("-", request.Fingerprint),
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            IsTextSelectionEnabled = true,
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Brush)Application.Current.Resources["AccentTextFillColorPrimaryBrush"],
        };
        AutomationProperties.SetAutomationId(phrase, "LoginRequestFingerprint");
        panel.Children.Add(phrase);
        panel.Children.Add(new TextBlock
        {
            Text = "It must match the phrase shown on the device that is logging in. If it doesn't, deny the request.",
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = Secondary,
        });
        // With Hello, the core asks Windows Hello to confirm after Approve (another program could
        // press the button, but can't pass Hello). Without it, say what that means.
        panel.Children.Add(new TextBlock
        {
            Text = windowsHello
                ? "After you choose Approve, Windows Hello asks you to confirm."
                : "Windows Hello isn't set up on this PC, so another program running as you could press Approve. Set up Windows Hello to protect login approvals.",
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = windowsHello ? Secondary : (Brush)Application.Current.Resources["SystemFillColorCautionBrush"],
        });

        var dialog = new ContentDialog
        {
            Title = "Approve login on another device?",
            Content = panel,
            PrimaryButtonText = "Approve",
            SecondaryButtonText = "Deny",
            CloseButtonText = "Later",
            // Approving should be a deliberate choice.
            DefaultButton = ContentDialogButton.Close,
        };
        // The request ends without this device: the server stops accepting an answer after a while
        // (the other device gives up too), or another of the account's devices answers it (servers
        // don't tell this one). The dialog closes then instead of offering buttons that would fail.
        var gone = false;
        void Gone()
        {
            gone = true;
            dialog.Hide();
        }
        var expiry = new DispatcherTimer();
        expiry.Tick += (_, _) =>
        {
            expiry.Stop();
            Gone();
        };
        if (request.Expires > 0)
        {
            expiry.Interval = left;
            expiry.Start();
        }
        using var watching = new CancellationTokenSource();
        _ = WatchAsync(vaultId, request.Id, Gone, watching.Token);
        ContentDialogResult choice;
        try
        {
            choice = await Dialogs.ShowAsync(dialog);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Another dialog is open; the request can be reviewed from Settings.
            return false;
        }
        finally
        {
            expiry.Stop();
            await watching.CancelAsync();
        }
        if (gone)
            return true;
        if (choice == ContentDialogResult.None)
        {
            s_deferred.Add(request.Id);
            return false;
        }
        var approve = choice == ContentDialogResult.Primary;
        try
        {
            await App.Core.AnswerLoginRequestAsync(vaultId, request.Id, approve, App.Window.Hwnd);
        }
        catch (CoreException ex)
        {
            // Includes a cancelled or failed Windows Hello prompt: the request then stays open.
            await Dialogs.ErrorAsync(approve ? "Couldn't approve the login" : "Couldn't deny the login", ex);
        }
        return true;
    }

    /// <summary>How often an open dialog checks that its request is still waiting.</summary>
    private static readonly TimeSpan s_checkInterval = TimeSpan.FromSeconds(5);

    /// <summary>Calls <paramref name="gone"/> once the request is answered elsewhere (or gone).</summary>
    private static async Task WatchAsync(string vaultId, string requestId, Action gone, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                await Task.Delay(s_checkInterval, ct);
                bool pending;
                try
                {
                    pending = await App.Core.LoginRequestPendingAsync(vaultId, requestId, ct);
                }
                catch (CoreException)
                {
                    // Offline for a moment, or locked: leave the dialog to the user and try again.
                    continue;
                }
                if (!pending)
                {
                    if (!ct.IsCancellationRequested)
                        gone();
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // The dialog closed.
        }
    }

    private static void AddDetail(Grid grid, string label, string value)
    {
        var row = grid.RowDefinitions.Count;
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var name = new TextBlock { Text = label, Foreground = Secondary };
        var text = new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
        Grid.SetRow(name, row);
        Grid.SetRow(text, row);
        Grid.SetColumn(text, 1);
        grid.Children.Add(name);
        grid.Children.Add(text);
    }

    private static string Age(long createdMs)
    {
        var created = DateTimeOffset.FromUnixTimeMilliseconds(createdMs).ToLocalTime();
        var span = DateTimeOffset.Now - created;
        var when = created.ToString("t", CultureInfo.CurrentCulture);
        return span.TotalMinutes < 1 ? $"Just now ({when})" : $"{(int)span.TotalMinutes} min ago ({when})";
    }
}
