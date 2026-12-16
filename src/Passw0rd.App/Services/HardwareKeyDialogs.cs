using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Hardware keys: device-local unlock, and key slots of Passw0rd vault files.</summary>
internal static class HardwareKeyDialogs
{
    private const string Help = "YubiKey: a slot set up for HMAC-SHA1 challenge-response (YubiKey Manager › Applications › OTP). Security key: any FIDO2 key with the hmac-secret extension; Windows asks for its PIN and a touch.";

    private static ComboBox KeyBox()
    {
        var box = new ComboBox { Header = "Key", HorizontalAlignment = HorizontalAlignment.Stretch };
        box.Items.Add("YubiKey, slot 2 (challenge-response)");
        box.Items.Add("YubiKey, slot 1 (challenge-response)");
        box.Items.Add("Security key (FIDO2)");
        box.SelectedIndex = 0;
        return box;
    }

    private static HardwareKeyRef KeyFrom(ComboBox box) => box.SelectedIndex switch
    {
        2 => new HardwareKeyRef { Kind = HardwareKind.Fido2 },
        1 => new HardwareKeyRef { Kind = HardwareKind.Yubikey, Slot = 1 },
        _ => new HardwareKeyRef { Kind = HardwareKind.Yubikey, Slot = 2 },
    };

    public static string Describe(HardwareKind kind, uint serial, uint slot) => kind == HardwareKind.Fido2
        ? "Security key"
        : serial != 0 ? $"YubiKey {serial}, slot {slot}" : $"YubiKey, slot {slot}";

    private static TextBlock Caption(string text) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
        Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
    };

    /// <summary>A dialog that runs <paramref name="action"/> while open and shows errors inline.</summary>
    private static async Task<bool> RunAsync(string title, string confirm, StackPanel panel, Func<Task> action)
    {
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var hint = Caption("Touch the key if it flashes, or follow the Windows prompt.");
        hint.Visibility = Visibility.Collapsed;
        panel.Children.Add(progress);
        panel.Children.Add(hint);
        panel.Children.Add(error);
        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = confirm,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                progress.Visibility = hint.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                await action();
            }
            catch (Exception ex) when (ex is CoreException or InvalidOperationException)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                args.Cancel = true;
            }
            finally
            {
                progress.Visibility = hint.Visibility = Visibility.Collapsed;
                dialog.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    /// <summary>Settings › Unlock with a hardware key (this device only).</summary>
    public static async Task<bool> EnableUnlockAsync(VaultInfo vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var box = KeyBox();
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(new TextBlock
        {
            Text = "Unlock this vault on this device with a hardware key instead of the master password, like Windows Hello. The key is asked once now.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(box);
        panel.Children.Add(Caption(Help));
        return await RunAsync("Unlock with a hardware key", "Set up", panel, async () =>
            App.Vaults.Publish(await App.Core.SetHardwareUnlockAsync(vault.Id, true, KeyFrom(box), App.Window.Hwnd)));
    }

    /// <summary>Settings › Security keys › Add (Passw0rd vault files).</summary>
    public static async Task AddVaultKeyAsync(VaultInfo vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var useSecureDesktop = App.Settings.UseSecureDesktopForVerifyOf(vault);
        var password = new SecureInputBox { Header = "Master password" };
        var box = KeyBox();
        var require = new CheckBox
        {
            Content = "Require a key: the master password alone no longer opens the vault",
            IsChecked = !vault.RequiresHardwareKey,
        };
        var panel = new StackPanel { Spacing = 12, MinWidth = 400 };
        panel.Children.Add(new TextBlock
        {
            Text = "The key is stored in the vault file, so it works on every device. Add a second key as a backup; the recovery key still opens the vault without one.",
            TextWrapping = TextWrapping.Wrap,
        });
        if (useSecureDesktop)
        {
            panel.Children.Add(SecureDialogs.CreateSecureDesktopCard(
                "Secure desktop input",
                "Your master password will be entered on the isolated Windows secure desktop."));
        }
        else
        {
            panel.Children.Add(password);
            password.Loaded += (_, _) => password.Focus(FocusState.Programmatic);
        }
        panel.Children.Add(box);
        panel.Children.Add(require);
        panel.Children.Add(Caption(Help));
        await RunAsync("Add a security key", "Add", panel, async () =>
        {
            if (useSecureDesktop)
            {
                using var typed = await App.Core.PromptSecureDesktopAsync(
                    "Add a security key",
                    "Type your master password to add this security key.",
                    ((FrameworkElement)App.Window.Content).ActualTheme == ElementTheme.Dark,
                    confirmLabel: "Add");
                App.Vaults.Publish(await App.Core.AddVaultHardwareKeyAsync(vault.Id, typed, KeyFrom(box), require.IsChecked == true, App.Window.Hwnd));
                return;
            }
            if (password.Length == 0)
                throw new InvalidOperationException("Enter the master password.");
            App.Vaults.Publish(await App.Core.AddVaultHardwareKeyAsync(vault.Id, password.Buffer, KeyFrom(box), require.IsChecked == true, App.Window.Hwnd));
        });
    }

    /// <summary>Settings › Security keys › Remove.</summary>
    public static async Task RemoveVaultKeyAsync(VaultInfo vault, int index)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var slot = vault.HardwareSlots[index];
        var last = vault.HardwareSlots.Count == 1;
        await SecureDialogs.VerifyAsync(
            "Remove security key",
            $"Remove {Describe(slot.Kind, slot.Serial, slot.Slot)} from this vault?" + (last ? " Afterwards the master password alone opens the vault." : ""),
            "Master password",
            async buffer => App.Vaults.Publish(await App.Core.RemoveVaultHardwareKeyAsync(vault.Id, buffer, (uint)index)),
            confirm: "Remove",
            vault: vault);
    }
}
