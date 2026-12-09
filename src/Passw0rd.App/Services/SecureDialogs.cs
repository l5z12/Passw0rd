using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Controls;
using Passw0rd.Core;

namespace Passw0rd.App.Services;

/// <summary>Dialogs whose secret input goes through <see cref="SecureInputBox"/>.</summary>
internal static class SecureDialogs
{
    /// <summary>Minimum master-password length for new vaults (Bitwarden's current minimum).</summary>
    public const int MasterPasswordMinLength = 12;

    public sealed record NewSecretOptions(
        string Title,
        string Label,
        int MinLength,
        string Explanation,
        string Confirm = "Save",
        string? CheckBoxText = null,
        bool CheckBoxDefault = false,
        UIElement? Extra = null);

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
    public static async Task<bool> VerifyAsync(string title, string message, string label, Func<SecureInputBuffer, Task> action, string confirm = "Continue")
    {
        var input = new SecureInputBox { Header = label };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MinWidth = 360 };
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
