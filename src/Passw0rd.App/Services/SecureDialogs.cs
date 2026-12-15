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
    /// Content width for dialogs with <see cref="RecoveryKeyInputBox"/> (5 four-character boxes per
    /// row plus dashes ≈ 388 px, fitting well inside WinUI's default 548 px ContentDialog width).
    /// </summary>
    public const double RecoveryKeyDialogWidth = 420;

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
        var progress = CreateBusyBar();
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
            IsPrimaryButtonEnabled = false,
        };
        input.Loaded += (_, _) => input.Focus(FocusState.Programmatic);
        input.LengthChanged += (_, _) => dialog.IsPrimaryButtonEnabled = input.Length > 0;
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                await action(input.Buffer);
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                input.Clear();
                input.Focus(FocusState.Programmatic);
                args.Cancel = true;
            }
            finally
            {
                SetBusy(progress, false);
                dialog.IsPrimaryButtonEnabled = input.Length > 0;
                deferral.Complete();
            }
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    /// <summary>
    /// Lets the user check their master password against an unlocked vault without changing state;
    /// switches to a clean verified confirmation with a single Done button on match.
    /// </summary>
    public static async Task CheckPasswordAsync(string vaultId)
    {
        var input = new SecureInputBox { PlaceholderText = "Enter master password" };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var form = new StackPanel { Spacing = 10 };
        form.Children.Add(new TextBlock
        {
            Text = "Check that you remember the master password for this vault.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        });
        form.Children.Add(input);
        form.Children.Add(progress);
        form.Children.Add(error);

        var verified = CreateVerifiedPanel(
            "Master password verified",
            "This master password matches this vault.");
        verified.Visibility = Visibility.Collapsed;

        var root = new StackPanel { Width = DefaultDialogWidth };
        root.Children.Add(form);
        root.Children.Add(verified);

        var dialog = new ContentDialog
        {
            Title = "Verify master password",
            Content = root,
            PrimaryButtonText = "Verify",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
        };
        input.Loaded += (_, _) => input.Focus(FocusState.Programmatic);
        input.LengthChanged += (_, _) => dialog.IsPrimaryButtonEnabled = input.Length > 0;
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            var matched = false;
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                await App.Core.VerifyPasswordAsync(vaultId, input.Buffer);
                matched = true;
                input.Clear();
                form.Visibility = Visibility.Collapsed;
                verified.Visibility = Visibility.Visible;
                dialog.PrimaryButtonText = "";
                dialog.CloseButtonText = "Done";
                dialog.DefaultButton = ContentDialogButton.Close;
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                input.Clear();
                input.Focus(FocusState.Programmatic);
            }
            finally
            {
                SetBusy(progress, false);
                if (!matched)
                    dialog.IsPrimaryButtonEnabled = input.Length > 0;
                deferral.Complete();
            }
        };
        await Dialogs.ShowAsync(dialog);
    }

    /// <summary>
    /// Lets the user check their 13-group recovery key against an unlocked vault without changing
    /// state; switches to a clean verified confirmation with a single Done button on match.
    /// </summary>
    public static async Task CheckRecoveryKeyAsync(string vaultId)
    {
        var input = new RecoveryKeyInputBox();
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var form = new StackPanel { Spacing = 10 };
        form.Children.Add(new TextBlock
        {
            Text = "Enter your 13-group recovery key to check your backup.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        });
        form.Children.Add(input);
        form.Children.Add(progress);
        form.Children.Add(error);

        var verified = CreateVerifiedPanel(
            "Recovery key verified",
            "This recovery key unlocks this vault if you forget your master password.");
        verified.Visibility = Visibility.Collapsed;

        var root = new StackPanel { Width = RecoveryKeyDialogWidth };
        root.Children.Add(form);
        root.Children.Add(verified);

        var dialog = new ContentDialog
        {
            Title = "Verify recovery key",
            Content = root,
            PrimaryButtonText = "Verify",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
        };
        input.Loaded += (_, _) => input.FocusFirst();
        input.Changed += (_, _) =>
        {
            dialog.IsPrimaryButtonEnabled = input.IsComplete;
            if (error.IsOpen)
                error.IsOpen = false;
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            var matched = false;
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                using var buffer = input.CreateBuffer();
                await App.Core.VerifyRecoveryKeyAsync(vaultId, buffer);
                matched = true;
                input.Clear();
                form.Visibility = Visibility.Collapsed;
                verified.Visibility = Visibility.Visible;
                dialog.PrimaryButtonText = "";
                dialog.CloseButtonText = "Done";
                dialog.DefaultButton = ContentDialogButton.Close;
            }
            catch (CoreException ex)
            {
                error.Message = ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault. Check each group and try again."
                    : Dialogs.Describe(ex);
                error.IsOpen = true;
            }
            finally
            {
                SetBusy(progress, false);
                if (!matched)
                    dialog.IsPrimaryButtonEnabled = input.IsComplete;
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
            return await VerifyRecoveryKeyAsync(title, "First, enter your recovery key.", vault.Id);

        var usingRecovery = false;
        var passwordInput = new SecureInputBox { Header = "Current master password" };
        var recoveryInput = new RecoveryKeyInputBox { Header = "Recovery key", Visibility = Visibility.Collapsed };
        var toggle = new HyperlinkButton
        {
            Content = "Use recovery key instead",
            Padding = new Thickness(0),
        };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var panel = new StackPanel { Spacing = 10, Width = RecoveryKeyDialogWidth };
        panel.Children.Add(new TextBlock
        {
            Text = "First, enter your current master password or recovery key.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(passwordInput);
        panel.Children.Add(recoveryInput);
        panel.Children.Add(toggle);
        panel.Children.Add(progress);
        panel.Children.Add(error);
        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
        };
        void SyncButton() => dialog.IsPrimaryButtonEnabled = usingRecovery ? recoveryInput.IsComplete : passwordInput.Length > 0;
        passwordInput.LengthChanged += (_, _) => SyncButton();
        recoveryInput.Changed += (_, _) =>
        {
            SyncButton();
            if (error.IsOpen)
                error.IsOpen = false;
        };
        toggle.Click += (_, _) =>
        {
            usingRecovery = !usingRecovery;
            passwordInput.Visibility = usingRecovery ? Visibility.Collapsed : Visibility.Visible;
            recoveryInput.Visibility = usingRecovery ? Visibility.Visible : Visibility.Collapsed;
            toggle.Content = usingRecovery ? "Use current master password instead" : "Use recovery key instead";
            error.IsOpen = false;
            passwordInput.Clear();
            recoveryInput.Clear();
            SyncButton();
            if (usingRecovery)
                recoveryInput.FocusFirst();
            else
                passwordInput.Focus(FocusState.Programmatic);
        };
        passwordInput.Loaded += (_, _) => passwordInput.Focus(FocusState.Programmatic);
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                if (usingRecovery)
                {
                    using var buffer = recoveryInput.CreateBuffer();
                    await App.Core.VerifyRecoveryKeyAsync(vault.Id, buffer);
                }
                else
                {
                    await App.Core.VerifyPasswordAsync(vault.Id, passwordInput.Buffer);
                }
            }
            catch (CoreException ex)
            {
                error.Message = usingRecovery && ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault. Check each group and try again."
                    : Dialogs.Describe(ex);
                error.IsOpen = true;
                if (!usingRecovery)
                {
                    passwordInput.Clear();
                    passwordInput.Focus(FocusState.Programmatic);
                }
                args.Cancel = true;
            }
            finally
            {
                SetBusy(progress, false);
                SyncButton();
                deferral.Complete();
            }
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    private static async Task<bool> VerifyRecoveryKeyAsync(string title, string message, string vaultId)
    {
        var input = new RecoveryKeyInputBox { Header = "Recovery key" };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var panel = new StackPanel { Spacing = 10, Width = RecoveryKeyDialogWidth };
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(input);
        panel.Children.Add(progress);
        panel.Children.Add(error);
        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
        };
        input.Loaded += (_, _) => input.FocusFirst();
        input.Changed += (_, _) =>
        {
            dialog.IsPrimaryButtonEnabled = input.IsComplete;
            if (error.IsOpen)
                error.IsOpen = false;
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                using var buffer = input.CreateBuffer();
                await App.Core.VerifyRecoveryKeyAsync(vaultId, buffer);
            }
            catch (CoreException ex)
            {
                error.Message = ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault. Check each group and try again."
                    : Dialogs.Describe(ex);
                error.IsOpen = true;
                args.Cancel = true;
            }
            finally
            {
                SetBusy(progress, false);
                dialog.IsPrimaryButtonEnabled = input.IsComplete;
                deferral.Complete();
            }
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    /// <summary>A fixed-height progress bar toggled via Opacity so checking doesn't bounce the dialog vertically.</summary>
    private static ProgressBar CreateBusyBar() => new()
    {
        IsIndeterminate = false,
        Opacity = 0,
        Height = 4,
    };

    private static void SetBusy(ProgressBar bar, bool busy)
    {
        bar.IsIndeterminate = busy;
        bar.Opacity = busy ? 1 : 0;
    }

    private static Grid CreateVerifiedPanel(string heading, string detail)
    {
        var icon = new FontIcon
        {
            Glyph = "\uEC61",
            FontSize = 28,
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["Passw0rdGoodBrush"],
            VerticalAlignment = VerticalAlignment.Center,
        };
        var text = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock
        {
            Text = heading,
            Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"],
        });
        text.Children.Add(new TextBlock
        {
            Text = detail,
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        });
        var row = new Grid { ColumnSpacing = 12, Padding = new Thickness(0, 4, 0, 4) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.Children.Add(icon);
        Grid.SetColumn(text, 1);
        row.Children.Add(text);
        return row;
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
