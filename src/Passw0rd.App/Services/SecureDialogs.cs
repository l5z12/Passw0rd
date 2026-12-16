using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Passw0rd.App.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;
using Windows.System;
using Windows.UI.Core;

namespace Passw0rd.App.Services;

/// <summary>Dialogs whose secret input goes through <see cref="SecureInputBox"/>.</summary>
internal static class SecureDialogs
{
    /// <summary>Minimum master-password length for new vaults (Bitwarden's current minimum).</summary>
    public const int MasterPasswordMinLength = 12;

    /// <summary>
    /// Computes the recovery-key dialog content width to fit all 13 boxes on a single row (796 px)
    /// when the app window has room, wrapping cleanly to 7+6 or 5+5+3 only on narrow windows.
    /// </summary>
    private static double RecoveryDialogWidth()
    {
        var windowWidth = App.Window.Content is FrameworkElement fe && fe.ActualWidth > 0
            ? fe.ActualWidth
            : 960;
        return RecoveryKeyInputBox.WidthFor(windowWidth - 112);
    }

    /// <summary>
    /// Widens WinUI's ContentDialog inner card when a 1-row recovery-key dialog needs more than
    /// 548 px. Only override ContentDialogMaxWidth (never dialog.MaxWidth, which shrinks the
    /// full-window overlay and pushes the dialog to the left edge).
    /// </summary>
    private static void ConfigureDialogWidth(ContentDialog dialog, double contentWidth)
    {
        var outer = contentWidth + 56;
        if (outer > 548)
            dialog.Resources["ContentDialogMaxWidth"] = outer;
    }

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
    public static Task<bool> VerifyAsync(string title, string message, string label, Func<SecureInputBuffer, Task> action, string confirm = "Continue", string? placeholder = null, double width = DefaultDialogWidth, VaultInfo? vault = null)
        => VerifyAsync(title, message, label, (buffer, _) => action(buffer), confirm, placeholder, width, vault);

    /// <summary>
    /// Asks for an existing secret and runs <paramref name="action"/> with it, passing whether the
    /// secret came from Passw0rd's isolated secure desktop.
    /// </summary>
    public static async Task<bool> VerifyAsync(string title, string message, string label, Func<SecureInputBuffer, bool, Task> action, string confirm = "Continue", string? placeholder = null, double width = DefaultDialogWidth, VaultInfo? vault = null)
    {
        var enforceSecureDesktop = App.Settings.UseSecureDesktopForVerifyOf(vault ?? App.Vaults.Current);
        var input = new SecureInputBox { Header = label, PlaceholderText = placeholder };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var panel = new StackPanel { Spacing = 12, Width = width };
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });

        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = confirm,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = enforceSecureDesktop,
        };

        var busy = false;
        var inSecureDesktop = false;
        var verifiedOnSecureDesktop = false;
        Grid? inputRow = null;
        Button? secureButton = null;
        Border? activeCard = null;

        void EnterSecureDesktopUi()
        {
            if (enforceSecureDesktop || inSecureDesktop)
                return;
            inSecureDesktop = true;
            input.ReleaseBuffer();
            if (inputRow is not null)
            {
                var idx = panel.Children.IndexOf(inputRow);
                panel.Children.Remove(inputRow);
                activeCard = CreateSecureDesktopCard(
                    "Secure desktop active",
                    "Normal-window input is closed while you type on the isolated Windows secure desktop.");
                if (idx >= 0)
                    panel.Children.Insert(idx, activeCard);
                else
                    panel.Children.Add(activeCard);
            }
        }

        void ExitSecureDesktopUi()
        {
            if (enforceSecureDesktop || !inSecureDesktop)
                return;
            inSecureDesktop = false;
            if (activeCard is not null && inputRow is not null)
            {
                var idx = panel.Children.IndexOf(activeCard);
                panel.Children.Remove(activeCard);
                if (idx >= 0)
                    panel.Children.Insert(idx, inputRow);
                else
                    panel.Children.Add(inputRow);
                activeCard = null;
            }
        }

        async Task<bool> RunOnSecureDesktopAsync()
        {
            if (busy)
                return false;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            dialog.IsPrimaryButtonEnabled = false;
            EnterSecureDesktopUi();
            var ok = false;
            try
            {
                using var typed = await PromptSecureDesktopAsync(title, message, confirmLabel: confirm);
                await action(typed, true);
                ok = true;
                return true;
            }
            catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
            {
                return false;
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                return false;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                if (!ok)
                {
                    ExitSecureDesktopUi();
                    dialog.IsPrimaryButtonEnabled = enforceSecureDesktop || input.Length > 0;
                    if (secureButton is not null)
                        secureButton.IsEnabled = true;
                }
            }
        }

        if (enforceSecureDesktop)
        {
            panel.Children.Add(CreateSecureDesktopCard(
                "Secure desktop input",
                "Your master password will be entered on the isolated Windows secure desktop."));
        }
        else
        {
            var (row, btn) = WrapWithSecureDesktop(input, async (_, _) =>
            {
                if (await RunOnSecureDesktopAsync())
                {
                    verifiedOnSecureDesktop = true;
                    dialog.Hide();
                }
            });
            inputRow = row;
            secureButton = btn;
            panel.Children.Add(row);
            input.Loaded += (_, _) => input.Focus(FocusState.Programmatic);
            input.LengthChanged += (_, _) =>
            {
                if (!busy && !inSecureDesktop)
                    dialog.IsPrimaryButtonEnabled = input.Length > 0;
            };
        }

        panel.Children.Add(progress);
        panel.Children.Add(error);

        async Task<bool> RunPrimaryAsync()
        {
            if (busy)
                return false;
            if (enforceSecureDesktop)
                return await RunOnSecureDesktopAsync();
            if (input.Length == 0)
                return false;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            dialog.IsPrimaryButtonEnabled = false;
            if (secureButton is not null)
                secureButton.IsEnabled = false;
            try
            {
                await action(input.Buffer, false);
                return true;
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                input.Clear();
                input.Focus(FocusState.Programmatic);
                return false;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                dialog.IsPrimaryButtonEnabled = enforceSecureDesktop || input.Length > 0;
                if (secureButton is not null)
                    secureButton.IsEnabled = true;
            }
        }

        dialog.Closing += (_, args) =>
        {
            if (busy)
                args.Cancel = true;
        };

        _ = new DialogAltShortcuts(
            dialog,
            onPrimary: async () =>
            {
                if (await RunPrimaryAsync())
                {
                    verifiedOnSecureDesktop = true;
                    dialog.Hide();
                }
            },
            onExtraKey: key =>
            {
                if (!enforceSecureDesktop && !inSecureDesktop && key == VirtualKey.K && !busy)
                {
                    _ = TriggerSecureDesktopAsync();
                    return true;
                }
                return false;
            },
            canClose: () => !busy);

        async Task TriggerSecureDesktopAsync()
        {
            if (await RunOnSecureDesktopAsync())
            {
                verifiedOnSecureDesktop = true;
                dialog.Hide();
            }
        }

        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                if (!await RunPrimaryAsync())
                    args.Cancel = true;
            }
            finally
            {
                deferral.Complete();
            }
        };
        var result = await Dialogs.ShowAsync(dialog);
        return verifiedOnSecureDesktop || result == ContentDialogResult.Primary;
    }

    /// <summary>
    /// Lets the user check their master password against an unlocked vault without changing state;
    /// switches to a clean verified confirmation with a single Done button on match.
    /// </summary>
    public static async Task CheckPasswordAsync(VaultInfo vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var vaultId = vault.Id;
        if (App.Settings.UseSecureDesktopForVerifyOf(vault))
        {
            await CheckOnSecureDesktopAsync(
                title: "Verify master password",
                promptMessage: "Type your master password to verify it.",
                verifiedHeading: "Master password verified",
                verifiedDetail: "This master password matches this vault.",
                verify: buffer => App.Core.VerifyPasswordAsync(vaultId, buffer, requireSecureDesktop: true),
                formatError: Dialogs.Describe,
                recoveryKey: false);
            return;
        }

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

        var busy = false;
        var inSecureDesktop = false;
        Grid? inputRow = null;
        Button? secureButton = null;
        Border? activeCard = null;
        DialogAltShortcuts shortcuts = null!;

        void ShowVerified()
        {
            input.ReleaseBuffer();
            form.Visibility = Visibility.Collapsed;
            verified.Visibility = Visibility.Visible;
            shortcuts.SetButtons("", "Done");
            dialog.DefaultButton = ContentDialogButton.Close;
        }

        void EnterSecureDesktopUi()
        {
            if (inSecureDesktop)
                return;
            inSecureDesktop = true;
            input.ReleaseBuffer();
            if (inputRow is not null)
            {
                var idx = form.Children.IndexOf(inputRow);
                form.Children.Remove(inputRow);
                activeCard = CreateSecureDesktopCard(
                    "Secure desktop active",
                    "Normal-window input is closed while you type on the isolated Windows secure desktop.");
                if (idx >= 0)
                    form.Children.Insert(idx, activeCard);
                else
                    form.Children.Add(activeCard);
            }
        }

        void ExitSecureDesktopUi()
        {
            if (!inSecureDesktop)
                return;
            inSecureDesktop = false;
            if (activeCard is not null && inputRow is not null)
            {
                var idx = form.Children.IndexOf(activeCard);
                form.Children.Remove(activeCard);
                if (idx >= 0)
                    form.Children.Insert(idx, inputRow);
                else
                    form.Children.Add(inputRow);
                activeCard = null;
            }
        }

        async Task RunSecureDesktopAsync()
        {
            if (busy || verified.Visibility == Visibility.Visible)
                return;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            dialog.IsPrimaryButtonEnabled = false;
            EnterSecureDesktopUi();
            var matched = false;
            try
            {
                using var typed = await PromptSecureDesktopAsync("Verify master password", "Type your master password to verify it.", confirmLabel: "Verify");
                await App.Core.VerifyPasswordAsync(vaultId, typed, requireSecureDesktop: true);
                matched = true;
                ShowVerified();
            }
            catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
            {
                // User cancelled the secure desktop prompt; restore normal input.
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                if (!matched)
                {
                    ExitSecureDesktopUi();
                    dialog.IsPrimaryButtonEnabled = input.Length > 0;
                    if (secureButton is not null)
                        secureButton.IsEnabled = true;
                }
            }
        }

        async Task RunVerifyAsync()
        {
            if (busy || inSecureDesktop || input.Length == 0 || verified.Visibility == Visibility.Visible)
                return;
            var matched = false;
            busy = true;
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                if (secureButton is not null)
                    secureButton.IsEnabled = false;
                await App.Core.VerifyPasswordAsync(vaultId, input.Buffer);
                matched = true;
                ShowVerified();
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
                busy = false;
                SetBusy(progress, false);
                if (!matched)
                {
                    dialog.IsPrimaryButtonEnabled = input.Length > 0;
                    if (secureButton is not null)
                        secureButton.IsEnabled = true;
                }
            }
        }

        var (row, btn) = WrapWithSecureDesktop(input, async (_, _) => await RunSecureDesktopAsync());
        inputRow = row;
        secureButton = btn;
        form.Children.Add(row);
        form.Children.Add(progress);
        form.Children.Add(error);

        dialog.Closing += (_, args) =>
        {
            if (busy)
                args.Cancel = true;
        };

        shortcuts = new DialogAltShortcuts(
            dialog,
            onPrimary: RunVerifyAsync,
            onExtraKey: key =>
            {
                if (!inSecureDesktop && key == VirtualKey.K && verified.Visibility != Visibility.Visible && !busy)
                {
                    _ = RunSecureDesktopAsync();
                    return true;
                }
                return false;
            },
            canClose: () => !busy);

        input.Loaded += (_, _) => input.Focus(FocusState.Programmatic);
        input.LengthChanged += (_, _) =>
        {
            if (!busy && !inSecureDesktop)
                dialog.IsPrimaryButtonEnabled = input.Length > 0;
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            try
            {
                await RunVerifyAsync();
            }
            finally
            {
                deferral.Complete();
            }
        };
        await Dialogs.ShowAsync(dialog);
    }

    /// <summary>
    /// Lets the user check their 13-group recovery key against an unlocked vault without changing
    /// state; switches to a clean verified confirmation with a single Done button on match.
    /// </summary>
    public static async Task CheckRecoveryKeyAsync(VaultInfo vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var vaultId = vault.Id;
        if (App.Settings.UseSecureDesktopForRecoveryKeyOf(vault))
        {
            await CheckOnSecureDesktopAsync(
                title: "Verify recovery key",
                promptMessage: "Type your 13-group recovery key to verify your backup.",
                verifiedHeading: "Recovery key verified",
                verifiedDetail: "This recovery key unlocks this vault if you forget your master password.",
                verify: buffer => App.Core.VerifyRecoveryKeyAsync(vaultId, buffer, requireSecureDesktop: true),
                formatError: ex => ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault."
                    : Dialogs.Describe(ex),
                recoveryKey: true);
            return;
        }

        var dialogWidth = RecoveryDialogWidth();
        var input = new RecoveryKeyInputBox();
        input.SetMaxWidth(dialogWidth);
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var form = new StackPanel { Spacing = 10 };
        form.Children.Add(new TextBlock
        {
            Text = "Enter your 13-group recovery key to check your backup.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        });

        var verified = CreateVerifiedPanel(
            "Recovery key verified",
            "This recovery key unlocks this vault if you forget your master password.");
        verified.Visibility = Visibility.Collapsed;

        var root = new StackPanel { Width = dialogWidth };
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
        ConfigureDialogWidth(dialog, dialogWidth);

        var busy = false;
        var inSecureDesktop = false;
        Border? activeCard = null;
        DialogAltShortcuts shortcuts = null!;

        void ShowVerified()
        {
            input.ReleaseBuffer();
            form.Visibility = Visibility.Collapsed;
            verified.Visibility = Visibility.Visible;
            shortcuts.SetButtons("", "Done");
            dialog.DefaultButton = ContentDialogButton.Close;
        }

        HyperlinkButton secureLink = null!;

        void EnterSecureDesktopUi()
        {
            if (inSecureDesktop)
                return;
            inSecureDesktop = true;
            input.ReleaseBuffer();
            var idx = form.Children.IndexOf(input);
            form.Children.Remove(input);
            form.Children.Remove(secureLink);
            activeCard = CreateSecureDesktopCard(
                "Secure desktop active",
                "Normal-window input is closed while you type on the isolated Windows secure desktop.");
            if (idx >= 0)
                form.Children.Insert(idx, activeCard);
            else
                form.Children.Add(activeCard);
        }

        void ExitSecureDesktopUi()
        {
            if (!inSecureDesktop)
                return;
            inSecureDesktop = false;
            input.SetAltHints(false);
            SetSecureLinkAlt(secureLink, false);
            if (activeCard is not null)
            {
                var idx = form.Children.IndexOf(activeCard);
                form.Children.Remove(activeCard);
                if (idx >= 0)
                {
                    form.Children.Insert(idx, input);
                    form.Children.Insert(idx + 1, secureLink);
                }
                else
                {
                    form.Children.Add(input);
                    form.Children.Add(secureLink);
                }
                activeCard = null;
            }
        }

        async Task RunSecureDesktopAsync()
        {
            if (busy || verified.Visibility == Visibility.Visible)
                return;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            dialog.IsPrimaryButtonEnabled = false;
            EnterSecureDesktopUi();
            var matched = false;
            try
            {
                using var typed = await PromptSecureDesktopAsync(
                    "Verify recovery key",
                    "Type your 13-group recovery key to verify your backup.",
                    recoveryKey: true,
                    confirmLabel: "Verify");
                await App.Core.VerifyRecoveryKeyAsync(vaultId, typed, requireSecureDesktop: true);
                matched = true;
                ShowVerified();
            }
            catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
            {
                // User cancelled the secure desktop prompt; restore normal input.
            }
            catch (CoreException ex)
            {
                error.Message = ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault."
                    : Dialogs.Describe(ex);
                error.IsOpen = true;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                if (!matched)
                {
                    ExitSecureDesktopUi();
                    dialog.IsPrimaryButtonEnabled = input.IsComplete;
                    secureLink.IsEnabled = true;
                }
            }
        }

        async Task RunVerifyAsync()
        {
            if (busy || inSecureDesktop || !input.IsComplete || verified.Visibility == Visibility.Visible)
                return;
            var matched = false;
            busy = true;
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                secureLink.IsEnabled = false;
                await App.Core.VerifyRecoveryKeyAsync(vaultId, input.Buffer);
                matched = true;
                ShowVerified();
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
                busy = false;
                SetBusy(progress, false);
                if (!matched)
                {
                    dialog.IsPrimaryButtonEnabled = input.IsComplete;
                    secureLink.IsEnabled = true;
                }
            }
        }

        secureLink = CreateSecureDesktopLink(async (_, _) => await RunSecureDesktopAsync());

        form.Children.Add(input);
        form.Children.Add(secureLink);
        form.Children.Add(progress);
        form.Children.Add(error);

        dialog.Closing += (_, args) =>
        {
            if (busy)
                args.Cancel = true;
        };

        shortcuts = new DialogAltShortcuts(
            dialog,
            onPrimary: RunVerifyAsync,
            onAltChanged: alt =>
            {
                if (!alt || !inSecureDesktop)
                {
                    input.SetAltHints(alt);
                    SetSecureLinkAlt(secureLink, alt);
                }
            },
            onExtraKey: key =>
            {
                if (inSecureDesktop || verified.Visibility == Visibility.Visible || busy)
                    return false;
                if (key == VirtualKey.K)
                {
                    _ = RunSecureDesktopAsync();
                    return true;
                }
                return input.TryHandleAltKey(key);
            },
            onInsert: () =>
            {
                if (!inSecureDesktop && verified.Visibility != Visibility.Visible)
                    input.ToggleReveal();
            },
            canClose: () => !busy);

        input.Loaded += (_, _) => input.FocusFirst();
        input.Changed += (_, _) =>
        {
            if (!busy && !inSecureDesktop)
            {
                dialog.IsPrimaryButtonEnabled = input.IsComplete;
                if (error.IsOpen)
                    error.IsOpen = false;
            }
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            try
            {
                await RunVerifyAsync();
            }
            finally
            {
                deferral.Complete();
            }
        };
        await Dialogs.ShowAsync(dialog);
    }

    /// <summary>
    /// Runs a verification check directly on Passw0rd's secure desktop (when enabled by settings):
    /// on match shows the clean Verified dialog; on mismatch offers Try again (secure desktop) or
    /// Cancel without ever falling back to a normal-desktop text field.
    /// </summary>
    private static async Task CheckOnSecureDesktopAsync(
        string title,
        string promptMessage,
        string verifiedHeading,
        string verifiedDetail,
        Func<SecureInputBuffer, Task> verify,
        Func<CoreException, string> formatError,
        bool recoveryKey)
    {
        string? initialError;
        try
        {
            using var typed = await PromptSecureDesktopAsync(title, promptMessage, recoveryKey: recoveryKey, confirmLabel: "Verify");
            await verify(typed);
            initialError = null;
        }
        catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
        {
            return;
        }
        catch (CoreException ex)
        {
            initialError = formatError(ex);
        }

        if (initialError is null)
        {
            var done = new ContentDialog
            {
                Title = title,
                Content = new StackPanel { Width = DefaultDialogWidth, Children = { CreateVerifiedPanel(verifiedHeading, verifiedDetail) } },
                CloseButtonText = "Done",
                DefaultButton = ContentDialogButton.Close,
            };
            _ = new DialogAltShortcuts(done);
            await Dialogs.ShowAsync(done);
            return;
        }

        var error = new InfoBar
        {
            Severity = InfoBarSeverity.Error,
            IsClosable = false,
            Message = initialError,
            IsOpen = true,
        };
        var progress = CreateBusyBar();
        var retryForm = new StackPanel { Spacing = 10 };
        retryForm.Children.Add(CreateSecureDesktopCard(
            "Secure desktop input",
            "Try again on the isolated Windows secure desktop."));
        retryForm.Children.Add(progress);
        retryForm.Children.Add(error);

        var verified = CreateVerifiedPanel(verifiedHeading, verifiedDetail);
        verified.Visibility = Visibility.Collapsed;

        var root = new StackPanel { Width = DefaultDialogWidth };
        root.Children.Add(retryForm);
        root.Children.Add(verified);

        var dialog = new ContentDialog
        {
            Title = title,
            Content = root,
            PrimaryButtonText = "Try again",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        var retryBusy = false;
        DialogAltShortcuts retryShortcuts = null!;
        async Task RunRetryAsync()
        {
            if (retryBusy || verified.Visibility == Visibility.Visible)
                return;
            retryBusy = true;
            var matched = false;
            try
            {
                error.IsOpen = false;
                SetBusy(progress, true);
                dialog.IsPrimaryButtonEnabled = false;
                using var typed = await PromptSecureDesktopAsync(title, promptMessage, recoveryKey: recoveryKey, confirmLabel: "Verify");
                await verify(typed);
                matched = true;
                retryForm.Visibility = Visibility.Collapsed;
                verified.Visibility = Visibility.Visible;
                retryShortcuts.SetButtons("", "Done");
                dialog.DefaultButton = ContentDialogButton.Close;
            }
            catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
            {
                // Keep the retry dialog open so the user can retry or cancel.
            }
            catch (CoreException ex)
            {
                error.Message = formatError(ex);
                error.IsOpen = true;
            }
            finally
            {
                retryBusy = false;
                SetBusy(progress, false);
                if (!matched)
                    dialog.IsPrimaryButtonEnabled = true;
            }
        }
        dialog.Closing += (_, args) =>
        {
            if (retryBusy)
                args.Cancel = true;
        };
        retryShortcuts = new DialogAltShortcuts(dialog, onPrimary: RunRetryAsync, canClose: () => !retryBusy);
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            var deferral = args.GetDeferral();
            try
            {
                await RunRetryAsync();
            }
            finally
            {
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
                (buffer, fromSecureDesktop) => App.Core.VerifyPasswordAsync(vault.Id, buffer, requireSecureDesktop: fromSecureDesktop),
                vault: vault);
        if (!canPassword && canRecovery)
            return await VerifyRecoveryKeyAsync(title, "First, enter your recovery key.", vault);

        var usingRecovery = false;
        var passwordSecure = App.Settings.UseSecureDesktopForVerifyOf(vault);
        var recoverySecure = App.Settings.UseSecureDesktopForRecoveryKeyOf(vault);
        var inSecureDesktop = false;
        var busy = false;
        var verifiedOnSecureDesktop = false;

        var dialogWidth = recoverySecure ? DefaultDialogWidth : RecoveryDialogWidth();
        var passwordInput = new SecureInputBox { Header = "Current master password" };
        var recoveryInput = new RecoveryKeyInputBox { Header = "Recovery key" };
        recoveryInput.SetMaxWidth(dialogWidth);
        var (secureCard, secureDetail) = CreateSecureDesktopCardWithDetail("Secure desktop input", "");
        var toggle = new HyperlinkButton
        {
            Content = "Use recovery key instead",
            Padding = new Thickness(0),
        };
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var panel = new StackPanel { Spacing = 10, Width = dialogWidth };
        panel.Children.Add(new TextBlock
        {
            Text = "First, enter your current master password or recovery key.",
            TextWrapping = TextWrapping.Wrap,
        });

        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
        };
        ConfigureDialogWidth(dialog, dialogWidth);

        bool ActiveUsesSecureDesktop() => inSecureDesktop || (usingRecovery ? recoverySecure : passwordSecure);

        Grid? passwordRow = null;
        Button? passwordSecureBtn = null;
        StackPanel? recoveryContainer = null;
        HyperlinkButton? recoverySecureLink = null;

        void SyncControls()
        {
            var sd = ActiveUsesSecureDesktop();
            dialog.IsPrimaryButtonEnabled = !busy && (sd || (usingRecovery ? recoveryInput.IsComplete : passwordInput.Length > 0));
            if (passwordSecureBtn is not null)
                passwordSecureBtn.IsEnabled = !busy;
            if (recoverySecureLink is not null)
                recoverySecureLink.IsEnabled = !busy;
            toggle.IsEnabled = !busy;
        }

        void SyncMode()
        {
            var sd = ActiveUsesSecureDesktop();
            if (passwordRow is not null)
                passwordRow.Visibility = !usingRecovery && !sd ? Visibility.Visible : Visibility.Collapsed;
            if (recoveryContainer is not null)
                recoveryContainer.Visibility = usingRecovery && !sd ? Visibility.Visible : Visibility.Collapsed;
            secureCard.Visibility = sd ? Visibility.Visible : Visibility.Collapsed;
            if (sd)
            {
                secureDetail.Text = inSecureDesktop && !(usingRecovery ? recoverySecure : passwordSecure)
                    ? "Normal-window input is closed while you type on the isolated Windows secure desktop."
                    : (usingRecovery
                        ? "Your recovery key will be entered on the isolated Windows secure desktop."
                        : "Your current master password will be entered on the isolated Windows secure desktop.");
            }
            toggle.Content = usingRecovery ? "Use current master password instead" : "Use recovery key instead";
            SyncControls();
        }

        void EnterSecureDesktopUi()
        {
            if (inSecureDesktop)
                return;
            inSecureDesktop = true;
            passwordInput.ReleaseBuffer();
            recoveryInput.ReleaseBuffer();
            if (passwordRow is not null)
                panel.Children.Remove(passwordRow);
            if (recoveryContainer is not null)
                panel.Children.Remove(recoveryContainer);
            SyncMode();
        }

        void ExitSecureDesktopUi()
        {
            if (!inSecureDesktop)
                return;
            inSecureDesktop = false;
            recoveryInput.SetAltHints(false);
            if (recoverySecureLink is not null)
                SetSecureLinkAlt(recoverySecureLink, false);
            var insertAt = panel.Children.IndexOf(secureCard);
            if (insertAt < 0)
                insertAt = 1;
            if (passwordRow is not null && !panel.Children.Contains(passwordRow))
            {
                panel.Children.Insert(insertAt, passwordRow);
                insertAt++;
            }
            if (recoveryContainer is not null && !panel.Children.Contains(recoveryContainer))
                panel.Children.Insert(insertAt, recoveryContainer);
            SyncMode();
        }

        async Task<bool> RunActiveOnSecureDesktopAsync()
        {
            if (busy)
                return false;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            EnterSecureDesktopUi();
            var ok = false;
            try
            {
                var promptMsg = usingRecovery
                    ? "Type your 13-group recovery key."
                    : "Type your current master password.";
                using var typed = await PromptSecureDesktopAsync(title, promptMsg, recoveryKey: usingRecovery, confirmLabel: "Continue");
                if (usingRecovery)
                    await App.Core.VerifyRecoveryKeyAsync(vault.Id, typed, requireSecureDesktop: true);
                else
                    await App.Core.VerifyPasswordAsync(vault.Id, typed, requireSecureDesktop: true);
                ok = true;
                return true;
            }
            catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
            {
                return false;
            }
            catch (CoreException ex)
            {
                error.Message = usingRecovery && ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault."
                    : Dialogs.Describe(ex);
                error.IsOpen = true;
                return false;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                if (!ok)
                    ExitSecureDesktopUi();
                else
                    SyncControls();
            }
        }

        if (!passwordSecure)
        {
            var (pwRow, pwBtn) = WrapWithSecureDesktop(passwordInput, async (_, _) =>
            {
                if (await RunActiveOnSecureDesktopAsync())
                {
                    verifiedOnSecureDesktop = true;
                    dialog.Hide();
                }
            });
            passwordRow = pwRow;
            passwordSecureBtn = pwBtn;
            panel.Children.Add(passwordRow);
        }

        if (!recoverySecure)
        {
            recoverySecureLink = CreateSecureDesktopLink(async (_, _) =>
            {
                if (await RunActiveOnSecureDesktopAsync())
                {
                    verifiedOnSecureDesktop = true;
                    dialog.Hide();
                }
            });

            recoveryContainer = new StackPanel { Spacing = 8 };
            recoveryContainer.Children.Add(recoveryInput);
            recoveryContainer.Children.Add(recoverySecureLink);
            panel.Children.Add(recoveryContainer);
        }

        panel.Children.Add(secureCard);
        panel.Children.Add(toggle);
        panel.Children.Add(progress);
        panel.Children.Add(error);

        passwordInput.LengthChanged += (_, _) => SyncControls();
        recoveryInput.Changed += (_, _) =>
        {
            SyncControls();
            if (!busy && !inSecureDesktop && error.IsOpen)
                error.IsOpen = false;
        };
        var altHeld = false;
        void SwitchMode()
        {
            usingRecovery = !usingRecovery;
            error.IsOpen = false;
            passwordInput.Clear();
            recoveryInput.Clear();
            SyncMode();
            toggle.Content = usingRecovery
                ? (altHeld ? "Use current master password instead (P)" : "Use current master password instead")
                : (altHeld ? "Use recovery key instead (R)" : "Use recovery key instead");
            if (!ActiveUsesSecureDesktop())
            {
                if (usingRecovery)
                    recoveryInput.FocusFirst();
                else
                    passwordInput.Focus(FocusState.Programmatic);
            }
        }
        toggle.Click += (_, _) => SwitchMode();
        SyncMode();
        if (!passwordSecure)
            passwordInput.Loaded += (_, _) =>
            {
                if (!usingRecovery && !inSecureDesktop)
                    passwordInput.Focus(FocusState.Programmatic);
            };
        if (!recoverySecure)
            recoveryInput.Loaded += (_, _) =>
            {
                if (usingRecovery && !inSecureDesktop)
                    recoveryInput.FocusFirst();
            };

        async Task<bool> RunPrimaryAsync()
        {
            if (busy)
                return false;
            if (ActiveUsesSecureDesktop())
                return await RunActiveOnSecureDesktopAsync();
            if (usingRecovery ? !recoveryInput.IsComplete : passwordInput.Length == 0)
                return false;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            SyncControls();
            try
            {
                if (usingRecovery)
                {
                    await App.Core.VerifyRecoveryKeyAsync(vault.Id, recoveryInput.Buffer);
                }
                else
                {
                    await App.Core.VerifyPasswordAsync(vault.Id, passwordInput.Buffer);
                }
                return true;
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
                return false;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                SyncControls();
            }
        }

        async Task TriggerSecureDesktopAsync()
        {
            if (await RunActiveOnSecureDesktopAsync())
            {
                verifiedOnSecureDesktop = true;
                dialog.Hide();
            }
        }

        dialog.Closing += (_, args) =>
        {
            if (busy)
                args.Cancel = true;
        };

        _ = new DialogAltShortcuts(
            dialog,
            onPrimary: async () =>
            {
                if (await RunPrimaryAsync())
                {
                    verifiedOnSecureDesktop = true;
                    dialog.Hide();
                }
            },
            onAltChanged: alt =>
            {
                altHeld = alt;
                if (!recoverySecure && (!alt || !inSecureDesktop))
                {
                    recoveryInput.SetAltHints(alt);
                    if (recoverySecureLink is not null)
                        SetSecureLinkAlt(recoverySecureLink, alt);
                }
                toggle.Content = usingRecovery
                    ? (alt ? "Use current master password instead (P)" : "Use current master password instead")
                    : (alt ? "Use recovery key instead (R)" : "Use recovery key instead");
            },
            onExtraKey: key =>
            {
                if (busy || inSecureDesktop)
                    return false;
                if ((key == VirtualKey.R && !usingRecovery) || (key == VirtualKey.P && usingRecovery))
                {
                    SwitchMode();
                    return true;
                }
                if (key == VirtualKey.K && !ActiveUsesSecureDesktop())
                {
                    _ = TriggerSecureDesktopAsync();
                    return true;
                }
                return usingRecovery && !recoverySecure && recoveryInput.TryHandleAltKey(key);
            },
            onInsert: () =>
            {
                if (usingRecovery && !recoverySecure && !inSecureDesktop)
                    recoveryInput.ToggleReveal();
            },
            canClose: () => !busy);

        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                if (!await RunPrimaryAsync())
                    args.Cancel = true;
            }
            finally
            {
                deferral.Complete();
            }
        };
        var result = await Dialogs.ShowAsync(dialog);
        return verifiedOnSecureDesktop || result == ContentDialogResult.Primary;
    }

    private static async Task<bool> VerifyRecoveryKeyAsync(string title, string message, VaultInfo vault)
    {
        var vaultId = vault.Id;
        var enforceSecureDesktop = App.Settings.UseSecureDesktopForRecoveryKeyOf(vault);
        var dialogWidth = enforceSecureDesktop ? DefaultDialogWidth : RecoveryDialogWidth();
        var input = new RecoveryKeyInputBox { Header = "Recovery key" };
        input.SetMaxWidth(dialogWidth);
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = CreateBusyBar();
        var panel = new StackPanel { Spacing = 10, Width = dialogWidth };
        panel.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });

        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = "Continue",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = enforceSecureDesktop,
        };
        ConfigureDialogWidth(dialog, dialogWidth);

        var busy = false;
        var inSecureDesktop = false;
        var verifiedOnSecureDesktop = false;
        HyperlinkButton? secureLink = null;
        Border? activeCard = null;

        void EnterSecureDesktopUi()
        {
            if (enforceSecureDesktop || inSecureDesktop)
                return;
            inSecureDesktop = true;
            input.ReleaseBuffer();
            var idx = panel.Children.IndexOf(input);
            panel.Children.Remove(input);
            if (secureLink is not null)
                panel.Children.Remove(secureLink);
            activeCard = CreateSecureDesktopCard(
                "Secure desktop active",
                "Normal-window input is closed while you type on the isolated Windows secure desktop.");
            if (idx >= 0)
                panel.Children.Insert(idx, activeCard);
            else
                panel.Children.Add(activeCard);
        }

        void ExitSecureDesktopUi()
        {
            if (enforceSecureDesktop || !inSecureDesktop)
                return;
            inSecureDesktop = false;
            input.SetAltHints(false);
            if (secureLink is not null)
                SetSecureLinkAlt(secureLink, false);
            if (activeCard is not null)
            {
                var idx = panel.Children.IndexOf(activeCard);
                panel.Children.Remove(activeCard);
                if (idx >= 0)
                {
                    panel.Children.Insert(idx, input);
                    if (secureLink is not null)
                        panel.Children.Insert(idx + 1, secureLink);
                }
                else
                {
                    panel.Children.Add(input);
                    if (secureLink is not null)
                        panel.Children.Add(secureLink);
                }
                activeCard = null;
            }
        }

        async Task<bool> RunOnSecureDesktopAsync()
        {
            if (busy)
                return false;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            dialog.IsPrimaryButtonEnabled = false;
            EnterSecureDesktopUi();
            var ok = false;
            try
            {
                using var typed = await PromptSecureDesktopAsync(
                    title,
                    "Type your 13-group recovery key.",
                    recoveryKey: true,
                    confirmLabel: "Continue");
                await App.Core.VerifyRecoveryKeyAsync(vaultId, typed, requireSecureDesktop: true);
                ok = true;
                return true;
            }
            catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
            {
                return false;
            }
            catch (CoreException ex)
            {
                error.Message = ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault."
                    : Dialogs.Describe(ex);
                error.IsOpen = true;
                return false;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                if (!ok)
                {
                    ExitSecureDesktopUi();
                    dialog.IsPrimaryButtonEnabled = enforceSecureDesktop || input.IsComplete;
                    if (secureLink is not null)
                        secureLink.IsEnabled = true;
                }
            }
        }

        if (enforceSecureDesktop)
        {
            panel.Children.Add(CreateSecureDesktopCard(
                "Secure desktop input",
                "Your recovery key will be entered on the isolated Windows secure desktop."));
        }
        else
        {
            secureLink = CreateSecureDesktopLink(async (_, _) =>
            {
                if (await RunOnSecureDesktopAsync())
                {
                    verifiedOnSecureDesktop = true;
                    dialog.Hide();
                }
            });
            panel.Children.Add(input);
            panel.Children.Add(secureLink);
            input.Loaded += (_, _) => input.FocusFirst();
            input.Changed += (_, _) =>
            {
                if (!busy && !inSecureDesktop)
                {
                    dialog.IsPrimaryButtonEnabled = input.IsComplete;
                    if (error.IsOpen)
                        error.IsOpen = false;
                }
            };
        }

        panel.Children.Add(progress);
        panel.Children.Add(error);

        async Task<bool> RunPrimaryAsync()
        {
            if (busy)
                return false;
            if (enforceSecureDesktop)
                return await RunOnSecureDesktopAsync();
            if (!input.IsComplete)
                return false;
            busy = true;
            error.IsOpen = false;
            SetBusy(progress, true);
            dialog.IsPrimaryButtonEnabled = false;
            if (secureLink is not null)
                secureLink.IsEnabled = false;
            try
            {
                await App.Core.VerifyRecoveryKeyAsync(vaultId, input.Buffer);
                return true;
            }
            catch (CoreException ex)
            {
                error.Message = ex.Code == ErrorCode.AuthenticationFailed
                    ? "That recovery key didn't match this vault. Check each group and try again."
                    : Dialogs.Describe(ex);
                error.IsOpen = true;
                return false;
            }
            finally
            {
                busy = false;
                SetBusy(progress, false);
                dialog.IsPrimaryButtonEnabled = enforceSecureDesktop || input.IsComplete;
                if (secureLink is not null)
                    secureLink.IsEnabled = true;
            }
        }

        async Task TriggerSecureDesktopAsync()
        {
            if (await RunOnSecureDesktopAsync())
            {
                verifiedOnSecureDesktop = true;
                dialog.Hide();
            }
        }

        dialog.Closing += (_, args) =>
        {
            if (busy)
                args.Cancel = true;
        };

        _ = new DialogAltShortcuts(
            dialog,
            onPrimary: async () =>
            {
                if (await RunPrimaryAsync())
                {
                    verifiedOnSecureDesktop = true;
                    dialog.Hide();
                }
            },
            onAltChanged: alt =>
            {
                if (!enforceSecureDesktop && (!alt || !inSecureDesktop))
                {
                    input.SetAltHints(alt);
                    if (secureLink is not null)
                        SetSecureLinkAlt(secureLink, alt);
                }
            },
            onExtraKey: key =>
            {
                if (enforceSecureDesktop || inSecureDesktop || busy)
                    return false;
                if (key == VirtualKey.K)
                {
                    _ = TriggerSecureDesktopAsync();
                    return true;
                }
                return input.TryHandleAltKey(key);
            },
            onInsert: () =>
            {
                if (!enforceSecureDesktop && !inSecureDesktop)
                    input.ToggleReveal();
            },
            canClose: () => !busy);

        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                if (!await RunPrimaryAsync())
                    args.Cancel = true;
            }
            finally
            {
                deferral.Complete();
            }
        };
        var result = await Dialogs.ShowAsync(dialog);
        return verifiedOnSecureDesktop || result == ContentDialogResult.Primary;
    }

    private static Task<SecureInputBuffer> PromptSecureDesktopAsync(string caption, string message, bool recoveryKey = false, string confirmLabel = "")
        => App.Core.PromptSecureDesktopAsync(
            caption,
            message,
            ((FrameworkElement)App.Window.Content).ActualTheme == ElementTheme.Dark,
            recoveryKey: recoveryKey,
            confirmLabel: confirmLabel);

    private static (Grid Row, Button Button) WrapWithSecureDesktop(SecureInputBox input, RoutedEventHandler onClick)
    {
        var button = new Button
        {
            Style = (Style)Application.Current.Resources["FieldIconButtonStyle"],
            Margin = new Thickness(8, 0, 0, 0),
            Content = new FontIcon { Glyph = "\uE765", FontSize = 16 },
        };
        ToolTipService.SetToolTip(button, "Type it on the secure desktop, where keyloggers on your desktop can't see what you type");
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, "Type it on the secure desktop");
        button.Click += onClick;

        var row = new Grid();
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.Children.Add(input);
        Grid.SetColumn(button, 1);
        row.Children.Add(button);
        return (row, button);
    }

    private static HyperlinkButton CreateSecureDesktopLink(RoutedEventHandler onClick)
    {
        var label = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        label.Children.Add(new FontIcon { Glyph = "\uE765", FontSize = 14, VerticalAlignment = VerticalAlignment.Center });
        label.Children.Add(new TextBlock { Text = "Type on secure desktop", VerticalAlignment = VerticalAlignment.Center });
        var link = new HyperlinkButton
        {
            Content = label,
            Padding = new Thickness(0),
        };
        ToolTipService.SetToolTip(link, "Type it on the secure desktop, where keyloggers on your desktop can't see what you type");
        link.Click += onClick;
        return link;
    }

    private static void SetSecureLinkAlt(HyperlinkButton link, bool altHeld)
    {
        if (link.Content is StackPanel sp && sp.Children.Count > 1 && sp.Children[1] is TextBlock tb)
            tb.Text = altHeld ? "Type on secure desktop (K)" : "Type on secure desktop";
    }

    /// <summary>
    /// Adds classic Windows Alt mnemonics to a <see cref="ContentDialog"/>: holding Alt shows
    /// shortcut hints such as <c>Cancel (C)</c> / <c>Verify (V)</c> / <c>Done (D)</c>, and
    /// pressing Alt+letter invokes the matching action.
    /// </summary>
    private sealed class DialogAltShortcuts
    {
        private readonly ContentDialog _dialog;
        private readonly Func<Task>? _onPrimary;
        private readonly Action<bool>? _onAltChanged;
        private readonly Func<VirtualKey, bool>? _onExtraKey;
        private readonly Action? _onInsert;
        private readonly Func<bool>? _canClose;
        private readonly KeyEventHandler _keyDownHandler;
        private readonly KeyEventHandler _keyUpHandler;
        private string _primaryBase;
        private string _closeBase;
        private bool _altHeld;

        public DialogAltShortcuts(
            ContentDialog dialog,
            Func<Task>? onPrimary = null,
            Action<bool>? onAltChanged = null,
            Func<VirtualKey, bool>? onExtraKey = null,
            Action? onInsert = null,
            Func<bool>? canClose = null)
        {
            _dialog = dialog;
            _onPrimary = onPrimary;
            _onAltChanged = onAltChanged;
            _onExtraKey = onExtraKey;
            _onInsert = onInsert;
            _canClose = canClose;
            _primaryBase = dialog.PrimaryButtonText ?? "";
            _closeBase = dialog.CloseButtonText ?? "";
            _keyDownHandler = OnKeyDown;
            _keyUpHandler = OnKeyUp;
            _dialog.AddHandler(UIElement.KeyDownEvent, _keyDownHandler, handledEventsToo: true);
            _dialog.AddHandler(UIElement.KeyUpEvent, _keyUpHandler, handledEventsToo: true);
            App.Window.Activated += OnWindowActivated;
            _dialog.Closed += (_, _) =>
            {
                SetAlt(false);
                App.Window.Activated -= OnWindowActivated;
                _dialog.RemoveHandler(UIElement.KeyDownEvent, _keyDownHandler);
                _dialog.RemoveHandler(UIElement.KeyUpEvent, _keyUpHandler);
            };
        }

        public void SetButtons(string primary, string close)
        {
            _primaryBase = primary;
            _closeBase = close;
            ApplyLabels();
        }

        private void OnWindowActivated(object sender, Microsoft.UI.Xaml.WindowActivatedEventArgs args)
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
                SetAlt(false);
        }

        private void SetAlt(bool held)
        {
            if (_altHeld == held)
                return;
            _altHeld = held;
            ApplyLabels();
            _onAltChanged?.Invoke(held);
        }

        private void ApplyLabels()
        {
            var closeChar = Mnemonic(_closeBase, '\0');
            var primaryChar = Mnemonic(_primaryBase, closeChar);
            _dialog.CloseButtonText = _altHeld && closeChar != '\0' ? $"{_closeBase} ({closeChar})" : _closeBase;
            _dialog.PrimaryButtonText = _altHeld && primaryChar != '\0' ? $"{_primaryBase} ({primaryChar})" : _primaryBase;
        }

        private void OnKeyDown(object sender, KeyRoutedEventArgs e)
        {
            var ctrl = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(CoreVirtualKeyStates.Down);
            var shift = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Shift).HasFlag(CoreVirtualKeyStates.Down);
            var altDown = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Menu).HasFlag(CoreVirtualKeyStates.Down);

            if (e.Key == VirtualKey.Menu)
            {
                // Ignore AltGr (Ctrl+Alt on international keyboard layouts).
                SetAlt(!ctrl);
                return;
            }
            if (e.Key == VirtualKey.Insert && !ctrl && !shift && !altDown && _onInsert is not null && !e.Handled)
            {
                _onInsert();
                e.Handled = true;
                return;
            }
            // Rely on live Menu key state (excluding Ctrl/AltGr) rather than a latched flag so
            // Alt+Tab or switching to the secure desktop can never leave Alt shortcuts stuck on.
            if (!altDown || ctrl)
            {
                if (_altHeld)
                    SetAlt(false);
                return;
            }

            var closeChar = Mnemonic(_closeBase, '\0');
            if (Matches(e.Key, closeChar))
            {
                e.Handled = true;
                if (_canClose is null || _canClose())
                    _dialog.Hide();
                return;
            }
            var primaryChar = Mnemonic(_primaryBase, closeChar);
            if (Matches(e.Key, primaryChar) && _dialog.IsPrimaryButtonEnabled && _onPrimary is not null && !string.IsNullOrEmpty(_primaryBase))
            {
                e.Handled = true;
                _ = InvokePrimaryAsync();
                return;
            }
            if (_onExtraKey is not null && _onExtraKey(e.Key))
                e.Handled = true;
        }

        private async Task InvokePrimaryAsync()
        {
            try
            {
                if (_onPrimary is not null)
                    await _onPrimary();
            }
            catch (CoreException)
            {
                // Handled by the dialog's error InfoBar.
            }
        }

        private void OnKeyUp(object sender, KeyRoutedEventArgs e)
        {
            if (e.Key == VirtualKey.Menu || e.Key == VirtualKey.Control)
            {
                var ctrl = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(CoreVirtualKeyStates.Down);
                var altDown = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Menu).HasFlag(CoreVirtualKeyStates.Down);
                SetAlt(altDown && !ctrl);
            }
        }

        private static char Mnemonic(string label, char avoid)
        {
            foreach (var c in label)
            {
                var u = char.ToUpperInvariant(c);
                if (u is >= 'A' and <= 'Z' && u != avoid)
                    return u;
            }
            return '\0';
        }

        private static bool Matches(VirtualKey key, char letter)
            => letter is >= 'A' and <= 'Z' && key == (VirtualKey)letter;
    }

    internal static Border CreateSecureDesktopCard(string heading, string detail)
        => CreateSecureDesktopCardWithDetail(heading, detail).Card;

    private static (Border Card, TextBlock Detail) CreateSecureDesktopCardWithDetail(string heading, string detail)
    {
        var icon = new FontIcon
        {
            Glyph = "\uE765",
            FontSize = 18,
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["Passw0rdBrandBrush"],
            VerticalAlignment = VerticalAlignment.Center,
        };
        var detailText = new TextBlock
        {
            Text = detail,
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        };
        var text = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock
        {
            Text = heading,
            Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"],
        });
        text.Children.Add(detailText);

        var grid = new Grid { ColumnSpacing = 10 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.Children.Add(icon);
        Grid.SetColumn(text, 1);
        grid.Children.Add(text);

        var card = new Border
        {
            Style = (Style)Application.Current.Resources["CardBorderStyle"],
            Padding = new Thickness(12, 10, 12, 10),
            Child = grid,
        };
        return (card, detailText);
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
