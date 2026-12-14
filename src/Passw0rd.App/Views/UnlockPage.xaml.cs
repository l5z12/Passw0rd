using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

public sealed partial class UnlockPage : Page
{
    private enum Mode { Hello, Password, Pin, Recovery }

    /// <summary>Prevents overlapping Windows Hello prompts across page transitions.</summary>
    private static bool s_helloPromptInFlight;

    private Mode _mode = Mode.Password;
    private bool _busy;
    private bool _isAccount;
    private bool _isKeePass;
    private bool _helloAvailable;
    private bool _autoPrompted;
    private bool _waitForActivation;

    public UnlockPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private static VaultInfo? Vault => App.Vaults.Current;

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        App.Window.Activated -= OnWindowActivated;
        Dialogs.AllClosed -= OnDialogsAllClosed;
    }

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
        HardwareButton.Visibility = v.HardwareUnlockEnabled ? Visibility.Visible : Visibility.Collapsed;
        HardwareButtonText.Text = v.HardwareUnlockKind == HardwareKind.Fido2 ? "Security key" : "YubiKey";
        VaultPicker.ItemsSource = App.Vaults.Vaults;
        VaultPicker.SelectedItem = App.Vaults.Vaults.FirstOrDefault(x => x.Id == v.Id);
        VaultPicker.Visibility = App.Vaults.Vaults.Count > 1 ? Visibility.Visible : Visibility.Collapsed;

        // Render the expected mode immediately to avoid flashing the password input while checking Hello status.
        _helloAvailable = v.HelloEnabled;
        var preferHello = _helloAvailable && App.Settings.ShouldPreferWindowsHello(v);
        SetMode(preferHello ? Mode.Hello : v.PinEnabled ? Mode.Pin : Mode.Password);

        var (justLocked, promptOnReturn) = App.Vaults.TakeLockTransition();
        if (v.HelloEnabled)
        {
            _helloAvailable = await IsHelloAvailableAsync();
            if (!IsLoaded || Vault?.Id != v.Id)
                return;
            if (!_helloAvailable)
            {
                SetMode(v.PinEnabled ? Mode.Pin : Mode.Password);
                return;
            }
        }
        if (!preferHello)
            return;

        App.Window.Activated -= OnWindowActivated;
        App.Window.Activated += OnWindowActivated;
        Dialogs.AllClosed -= OnDialogsAllClosed;
        Dialogs.AllClosed += OnDialogsAllClosed;

        if (justLocked)
        {
            // Stay quietly locked when locked in front of the user; when locked while minimized,
            // hidden, or stepping away, prompt once they return to Passw0rd.
            _waitForActivation = promptOnReturn || !CanAutoPromptNow();
            return;
        }

        if (CanAutoPromptNow())
            await TryAutoPromptHelloAsync();
        else
            _waitForActivation = true;
    }

    private static async Task<bool> IsHelloAvailableAsync()
    {
        try
        {
            return (await App.Core.GetHelloStatusAsync()).Available;
        }
        catch (CoreException)
        {
            return false;
        }
    }

    private static bool CanAutoPromptNow() => !App.NoActivate && !Dialogs.IsOpen && App.Window.IsVisibleAndActive;

    private async void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated)
            return;
        await TryPromptWaitingHelloAsync();
    }

    private async void OnDialogsAllClosed(object? sender, EventArgs e) => await TryPromptWaitingHelloAsync();

    internal async void OnSessionReturned() => await TryPromptWaitingHelloAsync();

    private async Task TryPromptWaitingHelloAsync()
    {
        if (!_waitForActivation || !IsLoaded || _mode != Mode.Hello || !CanAutoPromptNow())
            return;
        _waitForActivation = false;
        await TryAutoPromptHelloAsync();
    }

    internal void TryPromptHelloFromExternalRequest()
    {
        if (!IsLoaded || _busy || !_helloAvailable || _mode != Mode.Hello || Vault is not { } v || !App.Settings.ShouldPreferWindowsHello(v))
            return;
        _waitForActivation = false;
        _autoPrompted = false;
        if (CanAutoPromptNow())
            _ = TryAutoPromptHelloAsync();
        else
            _waitForActivation = true;
    }

    private async Task TryAutoPromptHelloAsync()
    {
        if (_autoPrompted || _busy || s_helloPromptInFlight || !IsLoaded || !_helloAvailable || _mode != Mode.Hello)
            return;
        if (Vault is not { } v || !App.Settings.ShouldPreferWindowsHello(v))
            return;
        _autoPrompted = true;
        _waitForActivation = false;
        await UnlockWithHelloAsync();
    }

    private void SetMode(Mode mode)
    {
        _mode = mode;
        var v = Vault;
        var helloMode = mode == Mode.Hello;
        if (!helloMode)
            _waitForActivation = false;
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
        SecretRow.Visibility = helloMode || AskOnSecureDesktop ? Visibility.Collapsed : Visibility.Visible;
        SecureDesktopButton.Visibility = mode == Mode.Password ? Visibility.Visible : Visibility.Collapsed;
        UnlockButton.Visibility = helloMode ? Visibility.Collapsed : Visibility.Visible;
        HelloPrimaryButton.Visibility = helloMode ? Visibility.Visible : Visibility.Collapsed;
        HelloButton.Visibility = !helloMode && _helloAvailable && v?.HelloEnabled == true ? Visibility.Visible : Visibility.Collapsed;
        Error.IsOpen = false;
        if (helloMode)
            HelloPrimaryButton.Focus(FocusState.Programmatic);
        else if (!AskOnSecureDesktop)
            Secret.Focus(FocusState.Programmatic);
    }

    /// <summary>The master password is asked on Passw0rd's own desktop (setting) rather than in this window.</summary>
    private bool AskOnSecureDesktop => _mode == Mode.Password && App.Settings.Current.SecureDesktopPassword;

    private void SetControlsEnabled(bool enabled)
    {
        UnlockButton.IsEnabled = HelloPrimaryButton.IsEnabled = HelloButton.IsEnabled = HardwareButton.IsEnabled = enabled;
        VaultPicker.IsEnabled = UsePasswordLink.IsEnabled = UsePinLink.IsEnabled = UseRecoveryLink.IsEnabled = SecureDesktopButton.IsEnabled = enabled;
    }

    private async Task UnlockAsync(Func<Task> unlock, bool isHello = false)
    {
        if (_busy)
            return;
        var vaultId = Vault?.Id;
        _busy = true;
        Error.IsOpen = false;
        Busy.Visibility = Visibility.Visible;
        var needsKey = _mode == Mode.Password && ((_isKeePass && YubiKeyBox.SelectedIndex > 0) || Vault?.RequiresHardwareKey == true);
        TouchHint.Visibility = needsKey ? Visibility.Visible : Visibility.Collapsed;
        SetControlsEnabled(false);
        try
        {
            await unlock(); // On success the window navigates away from this page.
        }
        catch (CoreException ex)
        {
            if (isHello && ex.Code != ErrorCode.Cancelled)
            {
                if (vaultId is not null)
                {
                    try
                    {
                        await App.Vaults.ReloadAsync(vaultId);
                    }
                    catch (CoreException)
                    {
                        // Keep the last known vault state if reloading fails.
                    }
                }
                if (!IsLoaded || Vault?.Id != vaultId)
                    return;
                Secret.Clear();
                if (ex.Code == ErrorCode.Unsupported)
                    _helloAvailable = false;
                SetMode(Vault?.PinEnabled == true ? Mode.Pin : Mode.Password);
                Error.Message = ex.Code == ErrorCode.AuthenticationFailed
                    ? !string.IsNullOrWhiteSpace(ex.Message) ? ex.Message : "Windows Hello couldn't unlock this vault. Unlock with your master password instead."
                    : Dialogs.Describe(ex);
                Error.IsOpen = true;
            }
            else if (ex.Code == ErrorCode.PinDisabled)
            {
                if (vaultId is not null)
                {
                    try
                    {
                        await App.Vaults.ReloadAsync(vaultId);
                    }
                    catch (CoreException)
                    {
                        // Keep the last known vault state if reloading fails.
                    }
                }
                if (!IsLoaded || Vault?.Id != vaultId)
                    return;
                Secret.Clear();
                SetMode(Mode.Password);
                Error.Message = Dialogs.Describe(ex);
                Error.IsOpen = true;
            }
            else
            {
                if (!IsLoaded || Vault?.Id != vaultId)
                    return;
                Secret.Clear();
                Error.Message = Dialogs.Describe(ex);
                Error.IsOpen = ex.Code != ErrorCode.Cancelled;
                if (_mode == Mode.Hello)
                    HelloPrimaryButton.Focus(FocusState.Programmatic);
                else if (!AskOnSecureDesktop)
                    Secret.Focus(FocusState.Programmatic);
            }
        }
        finally
        {
            _busy = false;
            Busy.Visibility = Visibility.Collapsed;
            TouchHint.Visibility = Visibility.Collapsed;
            SetControlsEnabled(true);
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

    private async void OnHello(object sender, RoutedEventArgs e) => await UnlockWithHelloAsync();

    private async Task UnlockWithHelloAsync()
    {
        if (s_helloPromptInFlight)
            return;
        s_helloPromptInFlight = true;
        try
        {
            await UnlockAsync(() => App.Vaults.UnlockCurrentAsync((core, id) => core.UnlockWithHelloAsync(id, App.Window.Hwnd)), isHello: true);
        }
        finally
        {
            s_helloPromptInFlight = false;
        }
    }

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
