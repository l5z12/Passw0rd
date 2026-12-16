using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>
/// The open vault's own settings (the menu's "Account" or "Vault settings"): its Bitwarden account
/// or its file, how this device unlocks it, and import and export. Passw0rd's settings are on
/// <see cref="SettingsPage"/>.
/// </summary>
public sealed partial class VaultSettingsPage : Page
{
    private bool _loading = true;
    private bool _helloAvailable = true;
    private BitwardenAccount? _account;

    public VaultSettingsPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += (_, _) => App.Vaults.StatusUpdated -= OnStatusUpdated;
    }

    private static VaultInfo Vault => App.Vaults.Current!;

    /// <summary>
    /// A background sync or live updates (re)connecting: the sync line follows, and a policy that
    /// arrived with the sync may have turned PIN unlock off.
    /// </summary>
    private void OnStatusUpdated(object? sender, VaultInfo info)
    {
        if (info.Id != App.Vaults.Current?.Id || Vault.Kind != VaultKind.Bitwarden)
            return;
        // "Syncing…" stays until Sync now has its answer.
        if (SyncNowButton.IsEnabled)
            ShowSync(Vault.LiveUpdates);
        if (Vault.Policy?.PinDisabled == true && PinToggle.IsEnabled)
        {
            var loading = _loading;
            _loading = true;
            ShowPin();
            _loading = loading;
        }
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        _loading = true;
        App.Vaults.StatusUpdated -= OnStatusUpdated;
        App.Vaults.StatusUpdated += OnStatusUpdated;
        ApproveRequestsToggle.IsOn = App.Settings.Current.ApproveLoginRequests;
        ShowVault();

        var hello = await App.Core.GetHelloStatusAsync();
        _helloAvailable = hello.Available;
        if (!_helloAvailable)
        {
            HelloToggle.IsEnabled = Vault.HelloEnabled;
            HelloDetail.Text = "Windows Hello is not set up on this device (Settings › Accounts › Sign-in options).";
            ShowPreferHello();
        ShowVaultSecureDesktop();
        }
        _loading = false;
    }

    private void ShowVault()
    {
        var wasLoading = _loading;
        _loading = true;
        var account = Vault.Kind == VaultKind.Bitwarden;
        PageTitle.Text = account ? "Account" : "Vault settings";
        VaultPath.Text = Vault.Path;
        AccountPanel.Visibility = DeleteAccountPanel.Visibility = account ? Visibility.Visible : Visibility.Collapsed;
        RenameRow.Visibility = PasswordRow.Visibility = LockedNameRow.Visibility = account ? Visibility.Collapsed : Visibility.Visible;
        if (!account)
            ShowLockedName();
        var keePass = Vault.Kind == VaultKind.Kdbx;
        VerifyAccountPasswordButton.Visibility = account && Vault.CanVerifyPassword ? Visibility.Visible : Visibility.Collapsed;
        VerifyPasswordButton.Visibility = !account && Vault.CanVerifyPassword ? Visibility.Visible : Visibility.Collapsed;
        RecoveryRow.Visibility = account || keePass ? Visibility.Collapsed : Visibility.Visible;
        VerifyRecoveryKeyButton.Visibility = !account && !keePass && Vault.HasRecoveryKey ? Visibility.Visible : Visibility.Collapsed;
        KeePassKeyRow.Visibility = KeePassEncryptionRow.Visibility = keePass ? Visibility.Visible : Visibility.Collapsed;
        if (keePass)
        {
            var (keyFile, slot) = App.Settings.KeePassKeyFor(Vault.Path);
            KeePassKeyDetail.Text = (keyFile is null ? "No key file" : "Key file: " + keyFile)
                + (slot is 1 or 2 ? $" · YubiKey slot {slot}" : "")
                + (Vault.Format.Length > 0 ? $" · {Vault.Format}" : "");
            _ = ShowKeePassEncryptionAsync();
        }
        if (account)
            _ = ShowAccountAsync();
        HelloToggle.IsOn = Vault.HelloEnabled;
        HelloToggle.IsEnabled = _helloAvailable || Vault.HelloEnabled;
        HelloExpander.IsExpanded = Vault.HelloEnabled;
        ShowPreferHello();
        ShowVaultSecureDesktop();
        HardwareToggle.IsOn = Vault.HardwareUnlockEnabled;
        HardwareDetail.Text = Vault.HardwareUnlockEnabled
            ? (Vault.HardwareUnlockKind == HardwareKind.Fido2 ? "Security key" : "YubiKey") + ", on this device only."
            : Vault.HardwareKey
                ? "Not available: this database already needs its YubiKey."
                : "A YubiKey or FIDO2 security key, on this device only.";
        HardwareToggle.IsEnabled = !Vault.HardwareKey;
        var ownVault = Vault.Kind == VaultKind.Local;
        VaultKeysRow.Visibility = ownVault ? Visibility.Visible : Visibility.Collapsed;
        DeviceBindingRow.Visibility = ownVault && (Vault.DeviceBindingAvailable || Vault.DeviceBound) ? Visibility.Visible : Visibility.Collapsed;
        DeviceBindingToggle.IsOn = Vault.DeviceBound;
        DeviceBindingToggle.IsEnabled = Vault.Unlocked;
        if (ownVault)
        {
            VaultKeysDetail.Text = Vault.HardwareSlots.Count == 0
                ? "None. Add a YubiKey or FIDO2 key so that the master password alone cannot open the vault file."
                : string.Join(", ", Vault.HardwareSlots.Select(s => HardwareKeyDialogs.Describe(s.Kind, s.Serial, s.Slot)))
                    + (Vault.RequiresHardwareKey ? ". Needed with the master password." : ". The master password alone also opens the vault.");
            RemoveVaultKeyMenu.Items.Clear();
            for (var i = 0; i < Vault.HardwareSlots.Count; i++)
            {
                var index = i;
                var s = Vault.HardwareSlots[i];
                var item = new MenuFlyoutItem { Text = HardwareKeyDialogs.Describe(s.Kind, s.Serial, s.Slot) };
                item.Click += async (_, _) => { await HardwareKeyDialogs.RemoveVaultKeyAsync(Vault, index); ShowVault(); };
                RemoveVaultKeyMenu.Items.Add(item);
            }
            RemoveVaultKeyButton.Visibility = Vault.HardwareSlots.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        ShowPin();
        ConvertVaultRow.Description = Vault.Kind switch
        {
            VaultKind.Local => "Save a copy as a KeePass database (.kdbx). The original file stays on disk.",
            VaultKind.Kdbx => "Save a copy as a Passw0rd vault (.pw0vault). The original file stays on disk.",
            _ => "Save your personal items as a Passw0rd vault (.pw0vault) or KeePass database (.kdbx).",
        };
        _loading = wasLoading;
    }

    // ---- KeePass encryption settings ----

    private KdbxEncryption? _encryption;

    private async Task ShowKeePassEncryptionAsync()
    {
        _encryption = null;
        KeePassEncryptionButton.IsEnabled = false;
        if (!Vault.Unlocked)
        {
            KeePassEncryptionDetail.Text = "Unlock the database to see or change how it is encrypted.";
            return;
        }
        var id = Vault.Id;
        try
        {
            var e = await App.Core.GetKdbxEncryptionAsync(id);
            if (App.Vaults.Current?.Id != id)
                return;
            _encryption = e;
            KeePassEncryptionDetail.Text = KeePassDialogs.Describe(e);
            KeePassEncryptionButton.IsEnabled = true;
        }
        catch (CoreException ex)
        {
            KeePassEncryptionDetail.Text = Dialogs.Describe(ex);
        }
    }

    private async void OnChangeKeePassEncryption(object sender, RoutedEventArgs e)
    {
        if (_encryption is null)
            return;
        var saved = await KeePassDialogs.EncryptionAsync(Vault, _encryption);
        if (saved is not null)
        {
            _encryption = saved;
            KeePassEncryptionDetail.Text = KeePassDialogs.Describe(saved);
        }
    }

    private void ShowPin()
    {
        PinToggle.IsOn = Vault.PinEnabled;
        var pinBlocked = Vault.Policy?.PinDisabled == true;
        PinToggle.IsEnabled = !pinBlocked;
        PinDetail.Text = pinBlocked
            ? "Turned off by an organization policy of this account."
            : !Vault.PinEnabled ? "On this device only. Turned off after 5 wrong attempts."
            : Vault.PinStorage switch
            {
                PinStorage.Tpm => "On this device only, checked by its security chip (TPM). Turned off after 5 wrong attempts.",
                PinStorage.Memory => "Until Passw0rd closes; then the master password is needed. Turned off after 5 wrong attempts.",
                PinStorage.Software => "On this device only. This PC has no usable TPM, so a program running as you could guess a short PIN: use a long one.",
                _ => "On this device only. Turned off after 5 wrong attempts.",
            };
    }

    // ---- Bitwarden account ----

    private async Task ShowAccountAsync()
    {
        _account = null;
        AccountKdfDetail.Text = "";
        AccountEmail.Text = Vault.AccountEmail;
        AccountServer.Text = Vault.Server;
        ShowSync(Vault.LiveUpdates);
        try
        {
            var details = await App.Core.GetBitwardenAccountAsync(Vault.Id);
            AccountEmail.Text = details.Name.Length > 0 && !details.Name.Equals(details.Email, StringComparison.OrdinalIgnoreCase)
                ? $"{details.Name} ({details.Email})"
                : details.Email;
            AccountFingerprint.Text = string.Join("-", details.Fingerprint);
            WeakKdf.IsOpen = details.WeakKdf && details.HasMasterPassword;
            _account = details;
            AccountKdfDetail.Text = details.Kdf is null ? "" : AccountDialogs.Describe(details.Kdf) + ". Changing them logs out every session.";
            AccountSecurityPanel.Visibility = details.HasMasterPassword ? Visibility.Visible : Visibility.Collapsed;
            NoMasterPasswordNote.Visibility = details.HasMasterPassword ? Visibility.Collapsed : Visibility.Visible;
            DeleteAccountButton.IsEnabled = details.HasMasterPassword;
            ShowSync(details.LiveUpdates);
        }
        catch (CoreException)
        {
            AccountFingerprint.Text = "";
        }
    }

    private void ShowSync(bool liveUpdates) =>
        AccountSync.Text = (Vault.Offline ? ShellPage.OfflineSince(Vault) + ": showing the data saved on this device."
            : Vault.LastSync > 0 ? "Last synced " + DateTimeOffset.FromUnixTimeMilliseconds(Vault.LastSync).ToLocalTime().ToString("g", System.Globalization.CultureInfo.CurrentCulture)
            : "Not synced yet.")
            + (liveUpdates ? " Live updates are on." : "")
            + (ShellPage.OfflineError(Vault) is { Length: > 0 } error ? "\n" + error : "");

    private async void OnChangeAccountPassword(object sender, RoutedEventArgs e) => await AccountDialogs.ChangeMasterPasswordAsync(Vault);

    private async void OnChangeAccountKdf(object sender, RoutedEventArgs e) => await AccountDialogs.ChangeKdfAsync(Vault, _account?.Kdf);

    private async void OnDeauthorizeSessions(object sender, RoutedEventArgs e) => await AccountDialogs.DeauthorizeSessionsAsync(Vault);

    private async void OnDeleteAccount(object sender, RoutedEventArgs e) => await AccountDialogs.DeleteAccountAsync(Vault);

    private async Task OpenWebVaultAsync(string route)
    {
        try
        {
            _account ??= await App.Core.GetBitwardenAccountAsync(Vault.Id);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't open the web vault", ex);
            return;
        }
        if (_account.Environment is { } env)
            await AccountDialogs.OpenWebVaultAsync(env.WebVaultUrl, route);
    }

    private async void OnWebVaultTwoStep(object sender, RoutedEventArgs e) => await OpenWebVaultAsync(AccountDialogs.WebVault.TwoStepLogin);

    private async void OnWebVaultEmergency(object sender, RoutedEventArgs e) => await OpenWebVaultAsync(AccountDialogs.WebVault.EmergencyAccess);

    private async void OnWebVaultKeyRotation(object sender, RoutedEventArgs e) => await OpenWebVaultAsync(AccountDialogs.WebVault.MasterPassword);

    private async void OnSyncNow(object sender, RoutedEventArgs e)
    {
        SyncNowButton.IsEnabled = false;
        AccountSync.Text = "Syncing…";
        try
        {
            Publish(await App.Core.SyncAsync(Vault.Id));
            App.Vaults.NotifyContentChanged(Vault.Id);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't sync", ex);
            // The failure marked the account offline, with why.
            try
            {
                await App.Vaults.ReloadAsync(Vault.Id);
            }
            catch (CoreException)
            {
                // The old state stays shown.
            }
            ShowVault();
        }
        finally
        {
            SyncNowButton.IsEnabled = true;
        }
    }

    private void OnApproveRequestsToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = ApproveRequestsToggle.IsOn;
        App.Settings.Update(s => s.ApproveLoginRequests = on);
        if (on)
            _ = LoginRequestDialogs.ReviewAsync(Vault.Id, quiet: true);
    }

    private async void OnCheckRequests(object sender, RoutedEventArgs e)
    {
        CheckRequestsButton.IsEnabled = false;
        try
        {
            await LoginRequestDialogs.ReviewAsync(Vault.Id, quiet: false);
        }
        finally
        {
            CheckRequestsButton.IsEnabled = true;
        }
    }

    private async void OnLogout(object sender, RoutedEventArgs e)
    {
        var v = Vault;
        if (!await Dialogs.ConfirmAsync("Log out?", $"Passw0rd forgets {v.Name} on this device: the saved vault data, PIN and Windows Hello unlock. Your data stays on the server.", "Log out", destructive: true))
            return;
        try
        {
            await App.Vaults.LogoutAsync(v.Id);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't log out", ex);
        }
    }

    private void Publish(VaultInfo info)
    {
        App.Vaults.Publish(info);
        ShowVault();
    }

    // ---- vault file ----

    private async void OnRename(object sender, RoutedEventArgs e)
    {
        var name = await Dialogs.PromptAsync("Rename vault", "Name", Vault.Name);
        if (string.IsNullOrWhiteSpace(name))
            return;
        try
        {
            Publish(await App.Core.RenameVaultAsync(Vault.Id, name));
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't rename the vault", ex);
        }
    }

    // ---- name while locked ----

    /// <summary>The vault file the row was filled for: saving never follows a switch to another vault.</summary>
    private string _lockedNamePath = "";

    private void ShowLockedName()
    {
        _lockedNamePath = Vault.Path;
        var chosen = App.Settings.LockedNameFor(_lockedNamePath);
        LockedNameKind.SelectedIndex = chosen is null ? 0 : chosen.OwnName ? 1 : 2;
        LockedNameBox.Text = chosen is { OwnName: false } ? chosen.Name : "";
        LockedNameRow.IsExpanded = LockedNameKind.SelectedIndex == 2;
        UpdateLockedNameRow();
    }

    private void UpdateLockedNameRow()
    {
        var kind = LockedNameKind.SelectedIndex;
        var fileName = Path.GetFileNameWithoutExtension(_lockedNamePath);
        // The text box keeps the typed name while another choice shows its name read-only.
        LockedNameBox.Visibility = kind == 2 ? Visibility.Visible : Visibility.Collapsed;
        LockedNamePreview.Visibility = kind == 2 ? Visibility.Collapsed : Visibility.Visible;
        LockedNamePreview.Text = kind == 1 ? Vault.Name : fileName;
        LockedNameDetail.Text = kind switch
        {
            1 => "The vault's own name. Passw0rd keeps it in its settings on this PC, unencrypted, and updates it when the vault is renamed.",
            2 => "A name you type. Passw0rd keeps it in its settings on this PC, unencrypted; the vault's own name stays encrypted.",
            _ => "The file's name. The vault's own name stays encrypted in the file.",
        };
    }

    private void OnLockedNameKindChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading)
            return;
        UpdateLockedNameRow();
        switch (LockedNameKind.SelectedIndex)
        {
            case 1:
                App.Settings.SetLockedName(_lockedNamePath, new LockedVaultName { OwnName = true, Name = Vault.Name });
                break;
            case 2:
                SaveTypedLockedName();
                LockedNameRow.IsExpanded = true;
                // The box is in the expander's items: focus it once the expansion has laid it out.
                DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () => LockedNameBox.Focus(FocusState.Programmatic));
                break;
            default:
                App.Settings.SetLockedName(_lockedNamePath, null);
                break;
        }
    }

    /// <summary>Saved as typed. Programmatic text changes also land here (WinUI raises them later), harmlessly.</summary>
    private void OnLockedNameTyped(object sender, TextChangedEventArgs e)
    {
        if (!_loading && LockedNameKind.SelectedIndex == 2)
            SaveTypedLockedName();
    }

    /// <summary>Empty: the file name shows until a name is typed.</summary>
    private void SaveTypedLockedName()
    {
        var name = LockedNameBox.Text.Trim();
        if (App.Settings.LockedNameFor(_lockedNamePath) is { OwnName: false } saved && saved.Name == name)
            return;
        App.Settings.SetLockedName(_lockedNamePath, new LockedVaultName { Name = name });
    }

    private async void OnChangeKeePassKey(object sender, RoutedEventArgs e)
    {
        await KeePassDialogs.ChangeKeyAsync(Vault);
        ShowVault();
    }

    private bool _actionInFlight;

    private async Task RunActionAsync(Func<Task> action)
    {
        if (_actionInFlight)
            return;
        _actionInFlight = true;
        try
        {
            await action();
        }
        finally
        {
            _actionInFlight = false;
        }
    }

    private async void OnVerifyPassword(object sender, RoutedEventArgs e)
        => await RunActionAsync(() => SecureDialogs.CheckPasswordAsync(Vault));

    private async void OnVerifyRecoveryKey(object sender, RoutedEventArgs e)
        => await RunActionAsync(() => SecureDialogs.CheckRecoveryKeyAsync(Vault));

    private async void OnChangePassword(object sender, RoutedEventArgs e)
        => await RunActionAsync(ChangePasswordAsync);

    private async Task ChangePasswordAsync()
    {
        var vault = Vault;
        var confirmsWithHello = await HelloConfirmsApprovalsAsync();
        if (!confirmsWithHello
            && !await SecureDialogs.VerifyLocalCredentialAsync("Change master password", vault))
            return;
        var explanation = vault.Kind == VaultKind.Kdbx
            ? "Windows Hello, PIN and hardware-key unlock turn off on this PC. Any key file or YubiKey set for this database stays in place."
            : "The vault also gets a new key, so older copies and backups that the old password opens show nothing saved from now on. "
                + "Windows Hello, PIN and hardware-key unlock turn off on this PC, and you get a new recovery key. "
                + "Other devices need the new password, and must open the vault again.";
        PasswordChanged? changed = null;
        await SecureDialogs.NewSecretAsync(
            new SecureDialogs.NewSecretOptions(
                "Change master password",
                "New master password",
                SecureDialogs.MasterPasswordMinLength,
                explanation,
                Confirm: "Change",
                Footer: Dialogs.HelloNote("Change", confirmsWithHello)),
            async (buffer, _) => changed = await App.Core.ChangePasswordAsync(vault.Id, buffer, App.Window.Hwnd));
        if (changed is null)
            return;
        Publish(changed.Vault);
        if (changed.RecoveryKey.Length > 0)
            await SecureDialogs.ShowRecoveryKeyAsync(changed.RecoveryKey);
    }

    private async void OnAddVaultKey(object sender, RoutedEventArgs e)
        => await RunActionAsync(async () =>
        {
            await HardwareKeyDialogs.AddVaultKeyAsync(Vault);
            ShowVault();
        });

    private async void OnDeviceBindingToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var bind = DeviceBindingToggle.IsOn;
        var vault = Vault;
        var done = await SecureDialogs.VerifyAsync(
            bind ? "Open only on this PC" : "Open on any PC",
            bind
                ? "Afterwards the master password opens this vault file only on this PC. On another PC, or after this PC's TPM is reset or Windows is reinstalled, only the recovery key opens it, so make sure you have it. Every wrong password counts towards the TPM's lockout, which Windows Hello PINs share. Making the TPM key can take a few seconds."
                : "Afterwards the master password alone opens this vault file again, on any PC. The TPM key is deleted.",
            "Master password",
            async password => await App.Core.SetDeviceBindingAsync(vault.Id, password, bind),
            bind ? "Tie to this PC" : "Untie",
            vault: vault);
        if (!done)
        {
            _loading = true;
            DeviceBindingToggle.IsOn = Vault.DeviceBound;
            _loading = false;
            return;
        }
        await App.Vaults.RefreshAsync();
        ShowVault();
    }

    private async void OnNewRecoveryKey(object sender, RoutedEventArgs e)
        => await RunActionAsync(NewRecoveryKeyAsync);

    private async Task NewRecoveryKeyAsync()
    {
        var vault = Vault;
        var confirmsWithHello = await HelloConfirmsApprovalsAsync();
        if (!confirmsWithHello
            && !await SecureDialogs.VerifyLocalCredentialAsync("Create a new recovery key", vault))
            return;
        var panel = new StackPanel { Spacing = 12, MinWidth = 360 };
        panel.Children.Add(new TextBlock
        {
            Text = "Your current recovery key will stop working.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(Dialogs.HelloNote("Create", confirmsWithHello));
        var dialog = new ContentDialog
        {
            Title = "Create a new recovery key?",
            Content = panel,
            PrimaryButtonText = "Create",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        if (await Dialogs.ShowAsync(dialog) != ContentDialogResult.Primary)
            return;
        try
        {
            await SecureDialogs.ShowRecoveryKeyAsync(await App.Core.RegenerateRecoveryKeyAsync(vault.Id, App.Window.Hwnd));
        }
        catch (CoreException ex) when (ex.Code == ErrorCode.Cancelled)
        {
            // User dismissed Windows Hello.
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't create a recovery key", ex);
        }
    }

    private static async Task<bool> HelloConfirmsApprovalsAsync()
    {
        try
        {
            return (await App.Core.GetHelloStatusAsync()).ConfirmsApprovals;
        }
        catch (CoreException)
        {
            return false;
        }
    }

    // ---- unlock on this device ----

    /// <summary>The vault the preference row was filled for: saving never follows a switch to another vault.</summary>
    private string _preferHelloPath = "";

    private void ShowPreferHello()
    {
        _preferHelloPath = Vault.Path;
        PreferHelloCard.IsEnabled = Vault.HelloEnabled && _helloAvailable;
        var chosen = App.Settings.VaultPreferWindowsHelloFor(_preferHelloPath);
        PreferHelloBox.SelectedIndex = chosen switch { true => 1, false => 2, null => 0 };
        UpdatePreferHelloDetail();
    }

    private void UpdatePreferHelloDetail()
    {
        if (!_helloAvailable)
        {
            PreferHelloDetail.Text = "Windows Hello is not set up on this device.";
            return;
        }
        if (!Vault.HelloEnabled)
        {
            PreferHelloDetail.Text = "Turn on Unlock with Windows Hello above to choose whether it is offered first for this vault.";
            return;
        }
        PreferHelloDetail.Text = PreferHelloBox.SelectedIndex switch
        {
            1 => "Offers Windows Hello first and prompts automatically for this vault.",
            2 => "Shows the master password (or PIN) first instead of prompting with Windows Hello.",
            _ => App.Settings.Current.PreferWindowsHello
                ? "Follows Settings: offers Windows Hello first and prompts automatically."
                : "Follows Settings: shows the master password (or PIN) first instead of prompting with Windows Hello.",
        };
    }

    private void OnPreferHelloChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || PreferHelloBox.SelectedIndex < 0)
            return;
        bool? prefer = PreferHelloBox.SelectedIndex switch { 1 => true, 2 => false, _ => null };
        App.Settings.SetVaultPreferWindowsHello(_preferHelloPath, prefer);
        UpdatePreferHelloDetail();
    }

    private string _secureDesktopPath = "";
    private bool _savingSecureDesktop;

    private void ShowVaultSecureDesktop()
    {
        var wasLoading = _loading;
        _loading = true;
        try
        {
            _secureDesktopPath = Vault.Path;
            var hasRecovery = Vault.Kind == VaultKind.Local;
            VaultSecureDesktopRecoveryCard.Visibility = hasRecovery ? Visibility.Visible : Visibility.Collapsed;
            var cfg = App.Settings.VaultSecureDesktopFor(_secureDesktopPath);
            VaultSecureDesktopModeBox.SelectedIndex = cfg switch
            {
                null => 0,
                { Enabled: true } => 1,
                { Enabled: false } => 2,
            };
            var s = App.Settings.Current;
            VaultSecureDesktopUnlockToggle.IsOn = cfg?.Unlock ?? s.SecureDesktopUnlock;
            VaultSecureDesktopVerifyToggle.IsOn = cfg?.Verify ?? s.SecureDesktopVerify;
            VaultSecureDesktopRecoveryToggle.IsOn = cfg?.RecoveryKey ?? s.SecureDesktopRecoveryKey;
            SyncVaultSecureDesktopChrome(cfg);
            VaultSecureDesktopExpander.IsExpanded = cfg?.Enabled == true;
        }
        finally
        {
            _loading = wasLoading;
        }
    }

    private void SyncVaultSecureDesktopChrome(VaultSecureDesktopConfig? cfg)
    {
        var customOn = cfg?.Enabled == true;
        VaultSecureDesktopModeBox.IsEnabled = !_savingSecureDesktop;
        VaultSecureDesktopUnlockCard.IsEnabled = !_savingSecureDesktop && customOn;
        VaultSecureDesktopVerifyCard.IsEnabled = !_savingSecureDesktop && customOn;
        VaultSecureDesktopRecoveryCard.IsEnabled = !_savingSecureDesktop && customOn;
        var hasRecovery = Vault.Kind == VaultKind.Local;
        VaultSecureDesktopDetail.Text = cfg switch
        {
            null => DescribeDefaultSecureDesktop(hasRecovery),
            { Enabled: false } => "Always off for this vault (normal window input; you can still switch to secure desktop per prompt).",
            { Enabled: true } => DescribeCustomSecureDesktop(cfg, hasRecovery),
        };
    }

    private static string DescribeDefaultSecureDesktop(bool hasRecovery)
    {
        var s = App.Settings.Current;
        if (!s.SecureDesktopPassword)
            return "Follows Settings (currently off).";
        var parts = new List<string>(3);
        if (s.SecureDesktopUnlock)
            parts.Add("unlocking");
        if (s.SecureDesktopVerify)
            parts.Add("verifying");
        if (hasRecovery && s.SecureDesktopRecoveryKey)
            parts.Add("recovery key");
        return parts.Count == 0
            ? "Follows Settings (currently on, no prompts selected)."
            : $"Follows Settings (currently on: {string.Join(", ", parts)}).";
    }

    private static string DescribeCustomSecureDesktop(VaultSecureDesktopConfig cfg, bool hasRecovery)
    {
        var parts = new List<string>(3);
        if (cfg.Unlock)
            parts.Add("unlocking");
        if (cfg.Verify)
            parts.Add("verifying");
        if (hasRecovery && cfg.RecoveryKey)
            parts.Add("recovery key");
        return parts.Count == 0
            ? "Always on for this vault, with no prompts selected below."
            : $"Always on for this vault ({string.Join(", ", parts)}).";
    }

    private async Task SaveVaultSecureDesktopAsync(VaultSecureDesktopConfig? next, bool expandIfSaved = false)
    {
        if (_savingSecureDesktop)
            return;
        var path = _secureDesktopPath;
        _savingSecureDesktop = true;
        SyncVaultSecureDesktopChrome(next);
        try
        {
            var (saved, error) = await App.Settings.SetVaultSecureDesktopAsync(path, next);
            if (!saved && error is not null)
                await Dialogs.InfoAsync("Setting not changed", error);
            if (saved && expandIfSaved && App.Vaults.Current?.Path == path)
                VaultSecureDesktopExpander.IsExpanded = true;
        }
        finally
        {
            _savingSecureDesktop = false;
            if (App.Vaults.Current?.Path == path)
            {
                var wasLoading = _loading;
                _loading = true;
                try
                {
                    var current = App.Settings.VaultSecureDesktopFor(path);
                    VaultSecureDesktopModeBox.SelectedIndex = current switch
                    {
                        null => 0,
                        { Enabled: true } => 1,
                        { Enabled: false } => 2,
                    };
                    var s = App.Settings.Current;
                    VaultSecureDesktopUnlockToggle.IsOn = current?.Unlock ?? s.SecureDesktopUnlock;
                    VaultSecureDesktopVerifyToggle.IsOn = current?.Verify ?? s.SecureDesktopVerify;
                    VaultSecureDesktopRecoveryToggle.IsOn = current?.RecoveryKey ?? s.SecureDesktopRecoveryKey;
                    SyncVaultSecureDesktopChrome(current);
                    if (current?.Enabled != true)
                        VaultSecureDesktopExpander.IsExpanded = false;
                }
                finally
                {
                    _loading = wasLoading;
                }
            }
        }
    }

    private async void OnVaultSecureDesktopModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _savingSecureDesktop || VaultSecureDesktopModeBox.SelectedIndex < 0)
            return;
        var s = App.Settings.Current;
        var existing = App.Settings.VaultSecureDesktopFor(_secureDesktopPath);
        VaultSecureDesktopConfig? next = VaultSecureDesktopModeBox.SelectedIndex switch
        {
            1 => new VaultSecureDesktopConfig
            {
                Enabled = true,
                Unlock = existing?.Unlock ?? s.SecureDesktopUnlock,
                Verify = existing?.Verify ?? s.SecureDesktopVerify,
                RecoveryKey = existing?.RecoveryKey ?? s.SecureDesktopRecoveryKey,
            },
            2 => new VaultSecureDesktopConfig
            {
                Enabled = false,
                Unlock = existing?.Unlock ?? s.SecureDesktopUnlock,
                Verify = existing?.Verify ?? s.SecureDesktopVerify,
                RecoveryKey = existing?.RecoveryKey ?? s.SecureDesktopRecoveryKey,
            },
            _ => null,
        };
        await SaveVaultSecureDesktopAsync(next, expandIfSaved: next?.Enabled == true);
    }

    private async void OnVaultSecureDesktopSubToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _savingSecureDesktop || VaultSecureDesktopModeBox.SelectedIndex != 1)
            return;
        var next = new VaultSecureDesktopConfig
        {
            Enabled = true,
            Unlock = VaultSecureDesktopUnlockToggle.IsOn,
            Verify = VaultSecureDesktopVerifyToggle.IsOn,
            RecoveryKey = VaultSecureDesktopRecoveryToggle.IsOn,
        };
        await SaveVaultSecureDesktopAsync(next);
    }

    private async void OnHelloToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || HelloToggle.IsOn == Vault.HelloEnabled)
            return;
        try
        {
            Publish(await App.Core.SetHelloAsync(Vault.Id, HelloToggle.IsOn, App.Window.Hwnd));
        }
        catch (CoreException ex)
        {
            ShowVault();
            if (ex.Code != ErrorCode.Cancelled)
                await Dialogs.ErrorAsync("Windows Hello", ex);
        }
    }

    private async void OnPinToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || PinToggle.IsOn == Vault.PinEnabled)
            return;
        VaultInfo? info = null;
        if (PinToggle.IsOn)
        {
            await SecureDialogs.NewSecretAsync(
                new SecureDialogs.NewSecretOptions(
                    "Set a PIN",
                    "PIN",
                    4,
                    "The PIN unlocks this vault on this device only. After 5 wrong attempts PIN unlock turns off.",
                    Confirm: "Set PIN",
                    CheckBoxText: "Require the master password after Passw0rd restarts",
                    CheckBoxDefault: true),
                async (buffer, requireMasterAfterRestart) =>
                    info = await App.Core.SetPinAsync(Vault.Id, buffer, persist: !requireMasterAfterRestart));
        }
        else
        {
            info = await App.Core.DisablePinAsync(Vault.Id);
        }
        if (info is not null)
            Publish(info);
        else
            ShowVault();
    }

    private async void OnHardwareToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        try
        {
            if (HardwareToggle.IsOn)
                await HardwareKeyDialogs.EnableUnlockAsync(Vault);
            else
                Publish(await App.Core.SetHardwareUnlockAsync(Vault.Id, false, null, App.Window.Hwnd));
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't change hardware key unlock", ex);
        }
        ShowVault();
    }

    // ---- items ----

    private async void OnImport(object sender, RoutedEventArgs e) => await InterchangeDialogs.ImportAsync();

    private async void OnExport(object sender, RoutedEventArgs e) => await InterchangeDialogs.ExportAsync();

    private async void OnConvertVault(object sender, RoutedEventArgs e) => await ConvertVaultDialogs.ConvertAsync();
}
