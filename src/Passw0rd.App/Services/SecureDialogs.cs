using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Dialogs whose secret input goes through <see cref="SecureInputBox"/>.</summary>
internal static class SecureDialogs
{
    /// <summary>Minimum master-password length for new vaults (Bitwarden's current minimum).</summary>
    public const int MasterPasswordMinLength = 12;

    /// <summary>
    /// Content width for dialogs that accept a recovery key: fits all 48 displayed bullets within
    /// WinUI's default ContentDialog width (548 px outer / 500 px inner) so typing never resizes it.
    /// </summary>
    public const double RecoveryKeyDialogWidth = 488;

    private const double DefaultDialogWidth = 380;

    public sealed record NewSecretOptions(
        string Title,
        string Label,
        int MinLength,
        string Explanation,
        string Confirm = "Save",
        string? CheckBoxText = null,
        bool CheckBoxDefault = false,
        UIElement? Extra = null,
        UIElement? Footer = null);

    /// <summary>
    /// Asks for a new secret twice. <paramref name="action"/> runs while the dialog is still open
    /// (the buffers are wiped when it closes); errors are shown inline.
    /// </summary>
    public static async Task<bool> NewSecretAsync(NewSecretOptions o, Func<SecureInputBuffer, bool, Task> action)
    {
        var first = new SecureInputBox { Header = o.Label, PlaceholderText = o.MinLength > 0 ? $"At least {o.MinLength} characters" : null };
        var second = new SecureInputBox { Header = "Confirm", PlaceholderText = "Type it again" };
        var check = o.CheckBoxText is null ? null : new CheckBox { Content = o.CheckBoxText, IsChecked = o.CheckBoxDefault };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(new TextBlock { Text = o.Explanation, TextWrapping = TextWrapping.Wrap, Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"] });
        if (o.Extra is not null)
            panel.Children.Add(o.Extra);
        panel.Children.Add(first);
        panel.Children.Add(second);
        if (check is not null)
            panel.Children.Add(check);
        if (o.Footer is not null)
            panel.Children.Add(o.Footer);
        panel.Children.Add(progress);
        panel.Children.Add(error);

        var dialog = new ContentDialog
        {
            Title = o.Title,
            Content = panel,
            PrimaryButtonText = o.Confirm,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        first.Loaded += (_, _) => first.Focus(FocusState.Programmatic);
        first.Submitted += (_, _) => second.Focus(FocusState.Programmatic);
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                if (first.Length < o.MinLength)
                    throw new InvalidOperationException($"Use at least {o.MinLength} characters.");
                if (!first.Buffer.SameTextAs(second.Buffer))
                    throw new InvalidOperationException("The two entries don't match.");
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                await action(first.Buffer, check?.IsChecked == true);
            }
            catch (Exception ex) when (ex is CoreException or InvalidOperationException)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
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

    /// <summary>Asks for an existing secret and runs <paramref name="action"/> with it.</summary>
    public static async Task<bool> VerifyAsync(string title, string message, string label, Func<SecureInputBuffer, Task> action, string confirm = "Continue", string? placeholder = null, double width = DefaultDialogWidth)
    {
        var input = new SecureInputBox { Header = label, PlaceholderText = placeholder };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, Width = width };
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(input);
        panel.Children.Add(progress);
        panel.Children.Add(error);
        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = confirm,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        input.Loaded += (_, _) => input.Focus(FocusState.Programmatic);
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                progress.Visibility = Visibility.Visible;
                await action(input.Buffer);
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                input.Clear();
                args.Cancel = true;
            }
            finally
            {
                progress.Visibility = Visibility.Collapsed;
                deferral.Complete();
            }
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    /// <summary>
    /// Lets the user check an existing secret (master password or recovery key) against the
    /// unlocked vault and shows the result inline without changing any state.
    /// </summary>
    public static async Task CheckAsync(
        string title,
        string message,
        string label,
        string successMessage,
        Func<SecureInputBuffer, Task> action,
        string? placeholder = null,
        double width = DefaultDialogWidth)
    {
        var input = new SecureInputBox { Header = label, PlaceholderText = placeholder };
        var status = new InfoBar { IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, Width = width };
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(input);
        panel.Children.Add(progress);
        panel.Children.Add(status);
        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = "Verify",
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Primary,
        };
        input.Loaded += (_, _) => input.Focus(FocusState.Programmatic);
        input.LengthChanged += (_, _) =>
        {
            if (input.Length > 0 && status.IsOpen && status.Severity == InfoBarSeverity.Success)
            {
                status.IsOpen = false;
                dialog.DefaultButton = ContentDialogButton.Primary;
            }
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            try
            {
                status.IsOpen = false;
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                await action(input.Buffer);
                input.Clear();
                status.Severity = InfoBarSeverity.Success;
                status.Message = successMessage;
                status.IsOpen = true;
                dialog.DefaultButton = ContentDialogButton.Close;
            }
            catch (CoreException ex)
            {
                status.Severity = InfoBarSeverity.Error;
                status.Message = Dialogs.Describe(ex);
                status.IsOpen = true;
                input.Clear();
                input.Focus(FocusState.Programmatic);
            }
            finally
            {
                progress.Visibility = Visibility.Collapsed;
                dialog.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        await Dialogs.ShowAsync(dialog);
    }

    /// <summary>
    /// Fallback verification for local vault credential changes when Windows Hello isn't set up:
    /// accepts the current master password and/or the recovery key (whichever the vault supports),
    /// and skips prompting when the database has neither (e.g. a key-file-only KeePass database).
    /// </summary>
    public static async Task<bool> VerifyLocalCredentialAsync(string title, VaultInfo vault)
    {
        var canPassword = vault.CanVerifyPassword;
        var canRecovery = vault.HasRecoveryKey;
        if (!canPassword && !canRecovery)
            return true;
        if (canPassword && !canRecovery)
            return await VerifyAsync(
                title,
                "First, enter your current master password.",
                "Current master password",
                buffer => App.Core.VerifyPasswordAsync(vault.Id, buffer));
        if (!canPassword && canRecovery)
            return await VerifyAsync(
                title,
                "First, enter your recovery key.",
                "Recovery key",
                buffer => App.Core.VerifyRecoveryKeyAsync(vault.Id, buffer),
                placeholder: "ABCD-EFGH-…",
                width: RecoveryKeyDialogWidth);

        var usingRecovery = false;
        var input = new SecureInputBox { Header = "Current master password" };
        var toggle = new HyperlinkButton
        {
            Content = "Use recovery key instead",
            Padding = new Thickness(0),
        };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, Width = RecoveryKeyDialogWidth };
        panel.Children.Add(new TextBlock
        {
            Text = "First, enter your current master password or recovery key.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(input);
        panel.Children.Add(toggle);
        panel.Children.Add(progress);
        panel.Children.Add(error);
        toggle.Click += (_, _) =>
        {
            usingRecovery = !usingRecovery;
            input.Header = usingRecovery ? "Recovery key" : "Current master password";
            input.PlaceholderText = usingRecovery ? "ABCD-EFGH-…" : null;
            toggle.Content = usingRecovery ? "Use current master password instead" : "Use recovery key instead";
            error.IsOpen = false;
            input.Clear();
            input.Focus(FocusState.Programmatic);
        };
        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        input.Loaded += (_, _) => input.Focus(FocusState.Programmatic);
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                if (usingRecovery)
                    await App.Core.VerifyRecoveryKeyAsync(vault.Id, input.Buffer);
                else
                    await App.Core.VerifyPasswordAsync(vault.Id, input.Buffer);
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                input.Clear();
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

    /// <summary>Shows a recovery key once; the user must confirm they saved it.</summary>
    public static async Task ShowRecoveryKeyAsync(string recoveryKey)
    {
        var key = new TextBlock
        {
            Text = recoveryKey,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
            FontSize = 16,
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = true,
        };
        var copy = new Button { Content = "Copy" };
        copy.Click += async (_, _) => await App.Core.CopyTextAsync(recoveryKey, App.Window.Hwnd, (uint)App.Settings.Current.ClipboardClearSeconds, sensitive: true);
        var saved = new CheckBox { Content = "I stored my recovery key somewhere safe" };
        var panel = new StackPanel { Spacing = 12, MaxWidth = 460 };
        panel.Children.Add(new TextBlock
        {
            Text = "This key unlocks the vault if you forget your master password. It is shown only now. Write it down or store it in a safe place; anyone who has it can open the vault.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(new Border { Style = (Style)Application.Current.Resources["CardBorderStyle"], Child = key });
        panel.Children.Add(copy);
        panel.Children.Add(saved);
        var dialog = new ContentDialog
        {
            Title = "Your recovery key",
            Content = panel,
            PrimaryButtonText = "Done",
            IsPrimaryButtonEnabled = false,
            DefaultButton = ContentDialogButton.Primary,
        };
        saved.Checked += (_, _) => dialog.IsPrimaryButtonEnabled = true;
        saved.Unchecked += (_, _) => dialog.IsPrimaryButtonEnabled = false;
        await Dialogs.ShowAsync(dialog);
    }

    /// <summary>The create-vault flow: location, name, master password, then the recovery key.</summary>
    public static async Task CreateVaultAsync()
    {
        var name = new TextBox { Header = "Vault name", Text = "My vault" };
        var path = await FilePickers.NewVaultAsync("Passw0rd");
        if (path is null)
            return;
        // Some pickers create an empty placeholder file; the core refuses to overwrite files.
        if (File.Exists(path) && new FileInfo(path).Length == 0)
            File.Delete(path);
        if (KeePassDialogs.IsKeePassPath(path))
        {
            await KeePassDialogs.CreateAsync(path);
            return;
        }
        var location = new TextBlock { Text = path, TextWrapping = TextWrapping.Wrap, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"] };
        var extra = new StackPanel { Spacing = 8 };
        extra.Children.Add(name);
        extra.Children.Add(location);

        string? recoveryKey = null;
        var created = await NewSecretAsync(
            new NewSecretOptions(
                "Create a vault",
                "Master password",
                MasterPasswordMinLength,
                "The master password encrypts the vault. It cannot be recovered without the recovery key you get next. A long passphrase is easiest to remember.",
                Confirm: "Create",
                Extra: extra),
            async (password, _) =>
            {
                var result = await App.Vaults.CreateAsync(path, name.Text, password);
                recoveryKey = result.RecoveryKey;
            });
        if (created && recoveryKey is not null)
            await ShowRecoveryKeyAsync(recoveryKey);
    }

    public static async Task OpenVaultAsync()
    {
        var path = await FilePickers.OpenVaultAsync();
        if (path is null)
            return;
        try
        {
            await App.Vaults.OpenAsync(path);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't open the vault", ex);
        }
    }
}
