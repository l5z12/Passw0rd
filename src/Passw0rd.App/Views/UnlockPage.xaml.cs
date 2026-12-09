using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

public sealed partial class UnlockPage : Page
{
    private enum Mode { Password, Pin, Recovery }

    /// <summary>Windows Hello is offered automatically once per app run.</summary>
    private static bool s_helloAutoPrompted;

    private Mode _mode = Mode.Password;
    private bool _busy;
    private bool _isAccount;
    private bool _isKeePass;

    public UnlockPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    private static VaultInfo? Vault => App.Vaults.Current;

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        var v = Vault;
        if (v is null)
            return;
        VaultName.Text = v.Name;
        _isAccount = v.Kind == VaultKind.Bitwarden;
        _isKeePass = v.Kind == VaultKind.Kdbx;
        if (_isKeePass)
        {
            var (keyFile, slot) = App.Settings.KeePassKeyFor(v.Path);
            KeyFileBox.Text = keyFile ?? "";
            YubiKeyBox.SelectedIndex = slot is 1 or 2 ? slot : 0;
        }
        VaultPath.Text = _isAccount ? $"Bitwarden · {v.Server}" : v.Path;
        CloseItem.Text = _isAccount ? "Log out" : "Close this vault";
        HelloButton.Visibility = v.HelloEnabled ? Visibility.Visible : Visibility.Collapsed;
        HardwareButton.Visibility = v.HardwareUnlockEnabled ? Visibility.Visible : Visibility.Collapsed;
        HardwareButtonText.Text = v.HardwareUnlockKind == HardwareKind.Fido2 ? "Security key" : "YubiKey";
        VaultPicker.ItemsSource = App.Vaults.Vaults;
        VaultPicker.SelectedItem = App.Vaults.Vaults.FirstOrDefault(x => x.Id == v.Id);
        VaultPicker.Visibility = App.Vaults.Vaults.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
        SetMode(v.PinEnabled ? Mode.Pin : Mode.Password);

        if (v.HelloEnabled && !s_helloAutoPrompted)
        {
            s_helloAutoPrompted = true;
            await UnlockAsync(() => App.Vaults.UnlockCurrentAsync((core, id) => core.UnlockWithHelloAsync(id, App.Window.Hwnd)));
        }
    }

    private void SetMode(Mode mode)
    {
        _mode = mode;
        var v = Vault;
        Secret.Clear();
        // A placeholder rather than a header: the field is the page's only input, so a left-aligned
        // label above it only broke up the centred column. It is also the field's accessible name.
        Secret.PlaceholderText = mode switch
        {
            Mode.Pin => "PIN",
            Mode.Recovery => "Recovery key (XXXX-XXXX-…)",
            _ => "Master password",
        };
        UsePasswordLink.Visibility = mode != Mode.Password ? Visibility.Visible : Visibility.Collapsed;
        UsePinLink.Visibility = mode != Mode.Pin && v?.PinEnabled == true ? Visibility.Visible : Visibility.Collapsed;
        KeePassOptions.Visibility = _isKeePass && mode == Mode.Password ? Visibility.Visible : Visibility.Collapsed;
        ClearKeyFileButton.IsEnabled = KeyFileBox.Text.Length > 0;
        UseRecoveryLink.Visibility = mode != Mode.Recovery && !_isAccount && !_isKeePass ? Visibility.Visible : Visibility.Collapsed;
        LinkRow.Visibility = UsePasswordLink.Visibility == Visibility.Visible || UsePinLink.Visibility == Visibility.Visible || UseRecoveryLink.Visibility == Visibility.Visible
            ? Visibility.Visible
            : Visibility.Collapsed;
        // With the secure desktop setting on, the master password is never typed in this window.
        SecretRow.Visibility = AskOnSecureDesktop ? Visibility.Collapsed : Visibility.Visible;
        SecureDesktopButton.Visibility = mode == Mode.Password ? Visibility.Visible : Visibility.Collapsed;
        Error.IsOpen = false;
        if (!AskOnSecureDesktop)
            Secret.Focus(FocusState.Programmatic);
    }

    /// <summary>The master password is asked on Passw0rd's own desktop (setting) rather than in this window.</summary>
    private bool AskOnSecureDesktop => _mode == Mode.Password && App.Settings.Current.SecureDesktopPassword;

    private async Task UnlockAsync(Func<Task> unlock)
    {
        if (_busy)
            return;
        _busy = true;
        Error.IsOpen = false;
        Busy.Visibility = Visibility.Visible;
        var needsKey = _mode == Mode.Password && ((_isKeePass && YubiKeyBox.SelectedIndex > 0) || Vault?.RequiresHardwareKey == true);
        TouchHint.Visibility = needsKey ? Visibility.Visible : Visibility.Collapsed;
        UnlockButton.IsEnabled = HelloButton.IsEnabled = HardwareButton.IsEnabled = false;
        try
        {
            await unlock(); // On success the window navigates away from this page.
        }
        catch (CoreException ex)
        {
            Error.Message = Dialogs.Describe(ex);
            Error.IsOpen = ex.Code != ErrorCode.Cancelled;
            Secret.Clear();
            if (ex.Code == ErrorCode.PinDisabled)
            {
                await App.Vaults.RefreshAsync();
                SetMode(Mode.Password);
                Error.Message = Dialogs.Describe(ex);
                Error.IsOpen = true;
            }
            Secret.Focus(FocusState.Programmatic);
        }
        finally
        {
            _busy = false;
            Busy.Visibility = Visibility.Collapsed;
            TouchHint.Visibility = Visibility.Collapsed;
            UnlockButton.IsEnabled = HelloButton.IsEnabled = HardwareButton.IsEnabled = true;
        }
    }

    private async void OnUnlock(object sender, RoutedEventArgs e)
    {
        if (AskOnSecureDesktop)
        {
            await UnlockOnSecureDesktopAsync();
            return;
        }
        var keePass = _isKeePass && _mode == Mode.Password;
        var keyFile = keePass && KeyFileBox.Text.Length > 0 ? KeyFileBox.Text : null;
        var slot = keePass ? YubiKeyBox.SelectedIndex : 0;
        if (Secret.Length == 0 && keyFile is null && slot == 0)
        {
            Secret.Focus(FocusState.Programmatic);
            return;
        }
        await UnlockWithAsync(Secret.Buffer);
    }

    private async void OnSecureDesktop(object sender, RoutedEventArgs e) => await UnlockOnSecureDesktopAsync();

    /// <summary>
    /// Windows' password prompt on the secure desktop: keyloggers and other programs on the normal
    /// desktop can't read the keystrokes, and the text goes straight into the core.
    /// </summary>
    private async Task UnlockOnSecureDesktopAsync()
    {
        if (_busy || Vault is not { } v)
            return;
        SecureInputBuffer typed;
        try
        {
            typed = await App.Core.PromptSecureDesktopAsync(
                "Unlock " + v.Name,
                $"Type the master password for {v.Name}.",
                ((FrameworkElement)App.Window.Content).ActualTheme == ElementTheme.Dark);
        }
        catch (CoreException ex)
        {
            Error.Message = Dialogs.Describe(ex);
            Error.IsOpen = ex.Code != ErrorCode.Cancelled;
            return;
        }
        using (typed)
            await UnlockWithAsync(typed);
    }

    private async Task UnlockWithAsync(SecureInputBuffer buffer)
    {
        var keePass = _isKeePass && _mode == Mode.Password;
        var keyFile = keePass && KeyFileBox.Text.Length > 0 ? KeyFileBox.Text : null;
        var slot = keePass ? YubiKeyBox.SelectedIndex : 0;
        if (keePass)
        {
            var path = Vault?.Path ?? "";
            await UnlockAsync(async () =>
            {
                await App.Vaults.UnlockCurrentAsync((core, id) => core.UnlockKeePassAsync(id, buffer, keyFile, KeePassDialogs.Slot(slot)));
                App.Settings.RememberKeePassKey(path, keyFile, slot);
            });
            return;
        }
        await UnlockAsync(() => App.Vaults.UnlockCurrentAsync(_mode switch
        {
            Mode.Pin => (core, id) => core.UnlockWithPinAsync(id, buffer),
            Mode.Recovery => (core, id) => core.UnlockWithRecoveryKeyAsync(id, buffer),
            _ => (core, id) => core.UnlockWithPasswordAsync(id, buffer, App.Window.Hwnd),
        }));
    }

    private void OnSubmitted(object? sender, EventArgs e) => OnUnlock(sender!, new RoutedEventArgs());

    /// <summary>A vault name too long for the column is trimmed; its tooltip shows all of it.</summary>
    private void OnNameTrimmedChanged(TextBlock sender, IsTextTrimmedChangedEventArgs args)
        => ToolTipService.SetToolTip(sender, sender.IsTextTrimmed ? sender.Text : null);

    private async void OnHello(object sender, RoutedEventArgs e)
        => await UnlockAsync(() => App.Vaults.UnlockCurrentAsync((core, id) => core.UnlockWithHelloAsync(id, App.Window.Hwnd)));

    private async void OnBrowseKeyFile(object sender, RoutedEventArgs e)
    {
        var path = await FilePickers.OpenKeyFileAsync();
        if (path is null)
            return;
        KeyFileBox.Text = path;
        ClearKeyFileButton.IsEnabled = true;
    }

    private void OnClearKeyFile(object sender, RoutedEventArgs e)
    {
        KeyFileBox.Text = "";
        ClearKeyFileButton.IsEnabled = false;
    }

    private async void OnHardwareKey(object sender, RoutedEventArgs e)
        => await UnlockAsync(() => App.Vaults.UnlockCurrentAsync((core, id) => core.UnlockWithHardwareKeyAsync(id, App.Window.Hwnd)));

    private void OnUsePassword(object sender, RoutedEventArgs e) => SetMode(Mode.Password);

    private void OnUsePin(object sender, RoutedEventArgs e) => SetMode(Mode.Pin);

    private void OnUseRecovery(object sender, RoutedEventArgs e) => SetMode(Mode.Recovery);

    private void OnVaultPicked(object sender, SelectionChangedEventArgs e)
    {
        if (VaultPicker.SelectedItem is VaultInfo v && v.Id != Vault?.Id)
            App.Vaults.Select(v.Id);
    }

    private async void OnOpenOther(object sender, RoutedEventArgs e) => await SecureDialogs.OpenVaultAsync();

    private async void OnCreateOther(object sender, RoutedEventArgs e) => await SecureDialogs.CreateVaultAsync();

    private void OnBitwardenLogin(object sender, RoutedEventArgs e) => App.Window.ShowBitwardenLogin();

    private async void OnCloseVault(object sender, RoutedEventArgs e)
    {
        if (Vault is { Kind: VaultKind.Bitwarden } account)
        {
            if (!await Dialogs.ConfirmAsync("Log out?", $"Passw0rd forgets {account.Name} on this device: the cached vault, PIN and Windows Hello unlock. Your data stays on the server.", "Log out", destructive: true))
                return;
            try
            {
                await App.Vaults.LogoutAsync(account.Id);
            }
            catch (CoreException ex)
            {
                await Dialogs.ErrorAsync("Couldn't log out", ex);
            }
            return;
        }
        if (Vault is { } v)
        {
            await App.Vaults.CloseAsync(v.Id);
            App.Settings.ForgetVault(v.Path);
        }
    }
}
