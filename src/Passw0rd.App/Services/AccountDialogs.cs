using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>
/// Bitwarden account settings Passw0rd changes itself: master password, KDF, ending every
/// session and deleting the account. Each ends every session on the server, so the account is
/// logged out afterwards (the core reports that as a status event).
/// </summary>
internal static class AccountDialogs
{
    private static TextBlock Explanation(string text) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
    };

    /// <summary>Shows <paramref name="dialog"/>; its primary button runs <paramref name="action"/> with errors inline.</summary>
    private static async Task<bool> RunAsync(ContentDialog dialog, StackPanel panel, Func<Task> action, Action? onError = null)
    {
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        panel.Children.Add(progress);
        panel.Children.Add(error);
        dialog.Content = new ScrollViewer { Content = panel };
        dialog.CloseButtonText = "Cancel";
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                await action();
            }
            catch (Exception ex) when (ex is CoreException or InvalidOperationException)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                onError?.Invoke();
                args.Cancel = true;
            }
            finally
            {
                progress.Visibility = Visibility.Collapsed;
                dialog.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    public static async Task ChangeMasterPasswordAsync(VaultInfo vault)
    {
        var current = new SecureInputBox { Header = "Current master password" };
        var first = new SecureInputBox { Header = "New master password", PlaceholderText = $"At least {SecureDialogs.MasterPasswordMinLength} characters" };
        var second = new SecureInputBox { Header = "Confirm new master password", PlaceholderText = "Type it again" };
        var hint = new TextBox { Header = "Master password hint (optional)", PlaceholderText = "Not the password itself" };
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(Explanation(
            "Every session of this account ends, here and on your other devices, and you log in again with the new password. "
            + "Passw0rd's PIN and Windows Hello unlock for the account are removed with the logout."));
        panel.Children.Add(current);
        panel.Children.Add(first);
        panel.Children.Add(second);
        panel.Children.Add(hint);
        current.Loaded += (_, _) => current.Focus(FocusState.Programmatic);
        current.Submitted += (_, _) => first.Focus(FocusState.Programmatic);
        first.Submitted += (_, _) => second.Focus(FocusState.Programmatic);
        var dialog = new ContentDialog
        {
            Title = "Change master password",
            PrimaryButtonText = "Change and log out",
            DefaultButton = ContentDialogButton.Primary,
        };
        await RunAsync(dialog, panel, async () =>
        {
            if (first.Length < SecureDialogs.MasterPasswordMinLength)
                throw new InvalidOperationException($"Use at least {SecureDialogs.MasterPasswordMinLength} characters.");
            if (!first.Buffer.SameTextAs(second.Buffer))
                throw new InvalidOperationException("The two new entries don't match.");
            if (first.Buffer.SameTextAs(current.Buffer))
                throw new InvalidOperationException("The new master password is the same as the current one.");
            await App.Core.ChangeMasterPasswordAsync(vault.Id, current.Buffer, first.Buffer, hint.Text, null);
        });
    }

    public static async Task ChangeKdfAsync(VaultInfo vault, BitwardenKdf? currentKdf)
    {
        // Labels only, in the order of Bitwarden's KDF numbers (0 PBKDF2, 1 Argon2id); the kind is the
        // SelectedIndex. An array of a C# record as ItemsSource crashed NativeAOT builds: CsWinRT
        // generates no collection interfaces for it, so WinUI rejects it as not a collection.
        var kind = new ComboBox { Header = "Key derivation function", MinWidth = 220 };
        kind.Items.Add("PBKDF2-SHA256");
        kind.Items.Add("Argon2id");
        var iterations = new NumberBox { Header = "Iterations", SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var memory = new NumberBox { Header = "Memory (MiB)", Minimum = 16, Maximum = 1024, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var parallelism = new NumberBox { Header = "Parallelism", Minimum = 1, Maximum = 16, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var argonPanel = new StackPanel { Spacing = 12 };
        argonPanel.Children.Add(memory);
        argonPanel.Children.Add(parallelism);
        var password = new SecureInputBox { Header = "Master password" };

        void ApplyDefaults(uint k)
        {
            if (k == 1)
            {
                iterations.Minimum = 2;
                iterations.Maximum = 10;
                iterations.SmallChange = 1;
                iterations.LargeChange = 1;
                iterations.Value = 3;
                memory.Value = 64;
                parallelism.Value = 4;
            }
            else
            {
                iterations.Minimum = 600_000;
                iterations.Maximum = 2_000_000;
                iterations.SmallChange = 50_000;
                iterations.LargeChange = 100_000;
                iterations.Value = 600_000;
            }
            argonPanel.Visibility = k == 1 ? Visibility.Visible : Visibility.Collapsed;
        }

        var startKind = currentKdf?.Kind == 1 ? 1u : 0u;
        kind.SelectedIndex = (int)startKind;
        ApplyDefaults(startKind);
        if (currentKdf is not null)
        {
            iterations.Value = Math.Clamp(currentKdf.Iterations, iterations.Minimum, iterations.Maximum);
            if (startKind == 1)
            {
                memory.Value = Math.Clamp(currentKdf.MemoryMib, memory.Minimum, memory.Maximum);
                parallelism.Value = Math.Clamp(currentKdf.Parallelism, parallelism.Minimum, parallelism.Maximum);
            }
        }
        uint SelectedKind() => kind.SelectedIndex == 1 ? 1u : 0u;
        kind.SelectionChanged += (_, _) => ApplyDefaults(SelectedKind());

        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        var described = currentKdf is null ? "" : "Now: " + Describe(currentKdf) + ". ";
        panel.Children.Add(Explanation(
            described + "Higher values make guessing the master password slower, and unlocking too: "
            + "on older phones Argon2id with a lot of memory can fail. Every session of the account ends and you log in again."));
        panel.Children.Add(kind);
        panel.Children.Add(iterations);
        panel.Children.Add(argonPanel);
        panel.Children.Add(password);
        var dialog = new ContentDialog
        {
            Title = "Encryption key settings",
            PrimaryButtonText = "Change and log out",
            DefaultButton = ContentDialogButton.Primary,
        };
        await RunAsync(dialog, panel, async () =>
        {
            if (password.Length == 0)
                throw new InvalidOperationException("Enter your master password.");
            if (double.IsNaN(iterations.Value) || (argonPanel.Visibility == Visibility.Visible && (double.IsNaN(memory.Value) || double.IsNaN(parallelism.Value))))
                throw new InvalidOperationException("Fill in every value.");
            var k = SelectedKind();
            var kdf = new BitwardenKdf { Kind = k, Iterations = (uint)iterations.Value };
            if (k == 1)
            {
                kdf.MemoryMib = (uint)memory.Value;
                kdf.Parallelism = (uint)parallelism.Value;
            }
            await App.Core.ChangeMasterPasswordAsync(vault.Id, password.Buffer, password.Buffer, "", kdf);
        }, password.Clear);
    }

    public static string Describe(BitwardenKdf kdf) => kdf.Kind == 1
        ? $"Argon2id, {kdf.MemoryMib} MiB, {kdf.Iterations} iterations, parallelism {kdf.Parallelism}"
        : $"PBKDF2-SHA256, {kdf.Iterations:N0} iterations";

    public static async Task DeauthorizeSessionsAsync(VaultInfo vault)
    {
        var password = new SecureInputBox { Header = "Master password" };
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(Explanation(
            "Every device and app logged in to this account is logged out, including Passw0rd here. "
            + "Use this if a device was lost or someone else may be logged in. Changes not synced yet on other devices are lost."));
        panel.Children.Add(password);
        password.Loaded += (_, _) => password.Focus(FocusState.Programmatic);
        var dialog = new ContentDialog
        {
            Title = "Log out everywhere",
            PrimaryButtonText = "Log out everywhere",
            DefaultButton = ContentDialogButton.Close,
        };
        await RunAsync(dialog, panel, async () =>
        {
            if (password.Length == 0)
                throw new InvalidOperationException("Enter your master password.");
            await App.Core.DeauthorizeSessionsAsync(vault.Id, password.Buffer);
        }, password.Clear);
    }

    public static async Task DeleteAccountAsync(VaultInfo vault)
    {
        var email = vault.AccountEmail;
        var confirm = new TextBox { Header = $"Type {email} to confirm" };
        var password = new SecureInputBox { Header = "Master password" };
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(new InfoBar
        {
            Severity = InfoBarSeverity.Error,
            IsClosable = false,
            IsOpen = true,
            Title = "This cannot be undone",
            Message = "The account and every item, folder, attachment and Send in it are deleted from the server. "
                + "Items shared with you by an organization stay with the organization. Export the vault first if you want to keep a copy.",
        });
        panel.Children.Add(confirm);
        panel.Children.Add(password);
        var dialog = new ContentDialog
        {
            Title = "Delete account",
            PrimaryButtonText = "Delete account",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = false,
        };
        confirm.TextChanged += (_, _) =>
            dialog.IsPrimaryButtonEnabled = string.Equals(confirm.Text.Trim(), email, StringComparison.OrdinalIgnoreCase);
        await RunAsync(dialog, panel, async () =>
        {
            if (!string.Equals(confirm.Text.Trim(), email, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Type the account's e-mail address to confirm.");
            if (password.Length == 0)
                throw new InvalidOperationException("Enter your master password.");
            await App.Core.DeleteAccountAsync(vault.Id, password.Buffer);
        }, password.Clear);
    }

    /// <summary>Web-vault pages for what Passw0rd leaves to the web vault.</summary>
    public static class WebVault
    {
        public const string TwoStepLogin = "#/settings/security/two-factor";
        public const string EmergencyAccess = "#/settings/emergency-access";
        public const string MasterPassword = "#/settings/security/password";
    }

    public static async Task OpenWebVaultAsync(string webVaultUrl, string route)
    {
        if (!Uri.TryCreate(webVaultUrl.TrimEnd('/') + "/" + route, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http"))
            return;
        if (App.UiTestBrowser is { } file)
        {
            await File.AppendAllTextAsync(file, uri.AbsoluteUri + "\n");
            return;
        }
        await Links.OpenAsync(uri);
    }
}
