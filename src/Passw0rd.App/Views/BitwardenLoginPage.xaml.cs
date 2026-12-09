using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;
using Windows.System;

namespace Passw0rd.App.Views;

/// <summary>
/// Logs in to a Bitwarden server: credentials, then two-step login or new-device verification as
/// the server asks. The master password goes from <c>SecureInputBox</c> straight to the core.
/// </summary>
public sealed partial class BitwardenLoginPage : Page
{
    private string? _loginId;
    private List<TwoFactorOption> _options = [];
    private bool _busy;
    private bool _emailSent;

    public BitwardenLoginPage()
    {
        InitializeComponent();
        _duoHandler = OnDuoCallback;
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private readonly Func<Uri, bool> _duoHandler;

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        var s = App.Settings.Current;
        ServerBox.SelectedIndex = Math.Clamp(s.BitwardenRegion, 0, 2);
        ServerUrl.Text = s.BitwardenServerUrl ?? "";
        EmailBox.Focus(FocusState.Programmatic);
        DuoCallback.Register();
        DuoCallback.Handler = _duoHandler;
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        if (DuoCallback.Handler == _duoHandler)
            DuoCallback.Handler = null;
        // Stops a wait for another device's approval, or for the browser.
        if (ApprovalPanel.Visibility == Visibility.Visible || SsoWaiting.Visibility == Visibility.Visible)
            _ = CancelLoginAsync();
    }

    private async Task CancelLoginAsync()
    {
        if (_loginId is not { } id)
            return;
        _loginId = null;
        try
        {
            await App.Core.BitwardenCancelLoginAsync(id);
        }
        catch (CoreException)
        {
            // Already gone.
        }
    }

    private void OnServerChanged(object sender, SelectionChangedEventArgs e)
    {
        var selfHosted = ServerBox.SelectedIndex == 2;
        ServerUrl.Visibility = CustomUrls.Visibility = selfHosted ? Visibility.Visible : Visibility.Collapsed;
    }

    private BitwardenEnvironment Environment() => ServerBox.SelectedIndex switch
    {
        1 => new BitwardenEnvironment { Region = BitwardenRegion.Eu },
        2 => new BitwardenEnvironment
        {
            Region = BitwardenRegion.SelfHosted,
            BaseUrl = ServerUrl.Text.Trim(),
            WebVaultUrl = WebVaultUrl.Text.Trim(),
            ApiUrl = ApiUrl.Text.Trim(),
            IdentityUrl = IdentityUrl.Text.Trim(),
            NotificationsUrl = NotificationsUrl.Text.Trim(),
            IconsUrl = IconsUrl.Text.Trim(),
        },
        _ => new BitwardenEnvironment { Region = BitwardenRegion.Us },
    };

    private async Task RunAsync(Func<Task> action)
    {
        if (_busy)
            return;
        _busy = true;
        Error.IsOpen = false;
        Busy.Visibility = Visibility.Visible;
        SetActionsEnabled(false);
        try
        {
            await action();
        }
        catch (CoreException ex)
        {
            Error.Message = Dialogs.Describe(ex);
            // A cancelled system prompt (security key) needs no message.
            Error.IsOpen = ex.Code != ErrorCode.Cancelled;
            if (ex.Code == ErrorCode.NotFound && _loginId is not null)
            {
                // The login expired; start over.
                _loginId = null;
                ShowStep(CredentialsPanel);
            }
        }
        finally
        {
            _busy = false;
            Busy.Visibility = Visibility.Collapsed;
            SetActionsEnabled(true);
        }
    }

    private void SetActionsEnabled(bool enabled)
    {
        foreach (var b in new Control[]
        {
            LoginButton, DeviceLoginButton, PasskeyLoginButton, SsoButton, ContinueButton, VerifyButton,
            SsoContinueButton, SetPasswordButton, TrustOtherDeviceButton, TrustAdminButton,
            TrustPasswordButton, KeyConnectorButton,
        })
        {
            b.IsEnabled = enabled;
        }
    }

    private void ShowStep(FrameworkElement panel, string? heading = null)
    {
        FrameworkElement[] panels =
            [CredentialsPanel, TwoFactorPanel, NewDevicePanel, ApprovalPanel, SsoPanel, SetPasswordPanel, DeviceTrustPanel, KeyConnectorPanel];
        foreach (var p in panels)
            p.Visibility = p == panel ? Visibility.Visible : Visibility.Collapsed;
        ApprovalRing.IsActive = panel == ApprovalPanel;
        if (panel != SsoPanel)
            ShowSsoWaiting(false);
        Heading.Text = heading ?? (panel == TwoFactorPanel ? "Two-step login"
            : panel == NewDevicePanel ? "Verify this device"
            : panel == ApprovalPanel ? "Log in with device"
            : panel == SsoPanel ? "Single sign-on"
            : panel == SetPasswordPanel ? "Set a master password"
            : panel == DeviceTrustPanel ? "Trust this device"
            : panel == KeyConnectorPanel ? "Confirm Key Connector"
            : "Log in to Bitwarden");
        Subheading.Text = panel == CredentialsPanel
            ? "Works with bitwarden.com, bitwarden.eu and self-hosted Bitwarden or Vaultwarden servers."
            : EmailBox.Text.Trim();
    }

    /// <summary>Checks the e-mail address and server; null (with the problem shown) if incomplete.</summary>
    private string? Target()
    {
        var email = EmailBox.Text.Trim();
        if (!email.Contains('@', StringComparison.Ordinal))
        {
            Error.Message = "Enter the e-mail address of your Bitwarden account.";
            Error.IsOpen = true;
            EmailBox.Focus(FocusState.Programmatic);
            return null;
        }
        return ServerChosen() ? email : null;
    }

    /// <summary>Checks that a self-hosted server has an address; false (with the problem shown) if not.</summary>
    private bool ServerChosen()
    {
        if (ServerBox.SelectedIndex == 2 && ServerUrl.Text.Trim().Length == 0 && ApiUrl.Text.Trim().Length == 0)
        {
            Error.Message = "Enter the address of your server.";
            Error.IsOpen = true;
            ServerUrl.Focus(FocusState.Programmatic);
            return false;
        }
        return true;
    }

    private void RememberServer() => App.Settings.Update(s =>
    {
        s.BitwardenRegion = ServerBox.SelectedIndex;
        s.BitwardenServerUrl = ServerUrl.Text.Trim();
    });

    private async void OnLogin(object sender, RoutedEventArgs e)
    {
        if (Target() is not { } email)
            return;
        if (Password.Length == 0)
        {
            Password.Focus(FocusState.Programmatic);
            return;
        }
        var env = Environment();
        await RunAsync(async () =>
        {
            var result = await App.Core.BitwardenLoginAsync(env, email, Password.Buffer);
            RememberServer();
            Password.Clear();
            await HandleAsync(result);
        });
    }

    // ---- log in with passkey ----

    private async void OnPasskeyLogin(object sender, RoutedEventArgs e)
    {
        if (!ServerChosen())
            return;
        var env = Environment();
        BitwardenLoginResult? result = null;
        await RunAsync(async () =>
        {
            result = await App.Core.BitwardenPasskeyLoginAsync(env, App.Window.Hwnd);
            RememberServer();
            Password.Clear();
        });
        if (result is null)
            return;
        await HandleAsync(result);
        if (result.Vault is { Unlocked: false } vault)
        {
            await Dialogs.InfoAsync(
                "Logged in",
                $"You're logged in as {vault.AccountEmail}. This passkey isn't set up to unlock your vault, " +
                "or your authenticator doesn't support it (PRF), so enter your master password to unlock.");
        }
    }

    // ---- log in with device ----

    private async void OnDeviceLogin(object sender, RoutedEventArgs e)
    {
        if (Target() is not { } email)
            return;
        await StartDeviceLoginAsync(email);
    }

    private async Task StartDeviceLoginAsync(string email)
    {
        _ssoUrl = null;
        var env = Environment();
        BitwardenLoginResult? result = null;
        await RunAsync(async () =>
        {
            result = await App.Core.BitwardenDeviceLoginAsync(env, email);
            RememberServer();
            Password.Clear();
        });
        if (result is not null)
            await HandleAsync(result);
    }

    /// <summary>Runs until the other device answers; the page may have moved on by then.</summary>
    private async Task WaitForApprovalAsync(string loginId)
    {
        try
        {
            var result = await App.Core.BitwardenWaitForApprovalAsync(loginId);
            if (_loginId == loginId)
                await HandleAsync(result);
        }
        catch (CoreException ex)
        {
            if (_loginId != loginId || ex.Code == ErrorCode.Cancelled)
                return;
            _loginId = null;
            _ssoUrl = null;
            Error.Message = Dialogs.Describe(ex);
            Error.IsOpen = true;
            ShowStep(CredentialsPanel);
        }
    }

    private async void OnResendRequest(object sender, RoutedEventArgs e)
    {
        await CancelLoginAsync();
        await StartDeviceLoginAsync(EmailBox.Text.Trim());
    }

    private async void OnUsePassword(object sender, RoutedEventArgs e)
    {
        await CancelLoginAsync();
        _ssoUrl = null;
        Error.IsOpen = false;
        ShowStep(CredentialsPanel);
        Password.Focus(FocusState.Programmatic);
    }

    private void OnPasswordSubmitted(object? sender, EventArgs e) => OnLogin(sender!, new RoutedEventArgs());

    private void OnEmailKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
            Password.Focus(FocusState.Programmatic);
    }

    private async Task HandleAsync(BitwardenLoginResult result)
    {
        _loginId = result.LoginId;
        switch (result.StepCase)
        {
            case BitwardenLoginResult.StepOneofCase.Vault:
                _loginId = null;
                _ssoUrl = null;
                App.Vaults.AddAccount(result.Vault); // Navigates to the vault (or its unlock page).
                break;
            case BitwardenLoginResult.StepOneofCase.TwoFactor:
                await ShowTwoFactorAsync(result.TwoFactor);
                break;
            case BitwardenLoginResult.StepOneofCase.NewDevice:
                NewDeviceText.Text = $"Bitwarden doesn't know this device yet. Enter the verification code sent to {result.NewDevice.Email}.";
                DeviceCodeBox.Text = "";
                ShowStep(NewDevicePanel);
                DeviceCodeBox.Focus(FocusState.Programmatic);
                break;
            case BitwardenLoginResult.StepOneofCase.DeviceApproval:
                ShowApproval(result.DeviceApproval.Fingerprint, admin: false);
                _ = WaitForApprovalAsync(result.LoginId);
                break;
            case BitwardenLoginResult.StepOneofCase.AdminApproval:
                ShowApproval(result.AdminApproval.Fingerprint, admin: true);
                _ = WaitForApprovalAsync(result.LoginId);
                break;
            case BitwardenLoginResult.StepOneofCase.Sso:
                await OpenSsoPageAsync(result.Sso.Url);
                _ = WaitForSsoAsync(result.LoginId);
                break;
            case BitwardenLoginResult.StepOneofCase.SetPassword:
                PolicyText.Text = PolicyDescription(result.SetPassword.Policy);
                NewPassword.Clear();
                ConfirmPassword.Clear();
                HintBox.Text = "";
                ShowStep(SetPasswordPanel);
                NewPassword.Focus(FocusState.Programmatic);
                break;
            case BitwardenLoginResult.StepOneofCase.DeviceTrust:
                var choices = result.DeviceTrust;
                TrustOtherDeviceButton.Visibility = choices.OtherDevice ? Visibility.Visible : Visibility.Collapsed;
                TrustAdminButton.Visibility = choices.Admin ? Visibility.Visible : Visibility.Collapsed;
                TrustPasswordButton.Visibility = choices.MasterPassword ? Visibility.Visible : Visibility.Collapsed;
                ShowStep(DeviceTrustPanel);
                break;
            case BitwardenLoginResult.StepOneofCase.KeyConnector:
                KeyConnectorHost.Text = result.KeyConnector.Host;
                ShowStep(KeyConnectorPanel);
                break;
        }
    }

    private void ShowApproval(IEnumerable<string> fingerprint, bool admin)
    {
        ApprovalFingerprint.Text = string.Join("-", fingerprint);
        ApprovalText.Text = admin
            ? "Your organization's admins were asked to approve this device. You can close Passw0rd meanwhile: once an admin approves, log in with single sign-on again and your vault unlocks."
            : "A login request was sent to your devices where this account is logged in (the Bitwarden apps, browser extension, web vault or Passw0rd). Approve it on one of them.";
        // A new request replaces the old one only for login with device; SSO logins start over.
        ResendLink.Visibility = _ssoUrl is null ? Visibility.Visible : Visibility.Collapsed;
        ShowStep(ApprovalPanel, admin ? "Admin approval" : null);
    }

    // ---- single sign-on ----

    /// <summary>The identity provider's page of the SSO login in progress (null: not an SSO login).</summary>
    private string? _ssoUrl;

    private void OnSso(object sender, RoutedEventArgs e)
    {
        if (!ServerChosen())
            return;
        Error.IsOpen = false;
        SsoIdentifierBox.Text = App.Settings.Current.BitwardenSsoIdentifier ?? "";
        ShowStep(SsoPanel);
        SsoIdentifierBox.Focus(FocusState.Programmatic);
    }

    private void OnSsoIdentifierKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
            OnSsoContinue(sender, new RoutedEventArgs());
    }

    private async void OnSsoContinue(object sender, RoutedEventArgs e)
    {
        await CancelLoginAsync();
        var env = Environment();
        var identifier = SsoIdentifierBox.Text.Trim();
        var email = EmailBox.Text.Trim();
        BitwardenLoginResult? result = null;
        await RunAsync(async () =>
        {
            result = await App.Core.BitwardenSsoLoginAsync(env, identifier, email);
            RememberServer();
            App.Settings.Update(s => s.BitwardenSsoIdentifier = identifier);
        });
        if (result is not null)
            await HandleAsync(result);
    }

    private async Task OpenSsoPageAsync(string url)
    {
        _ssoUrl = url;
        ShowStep(SsoPanel);
        ShowSsoWaiting(true);
        await OpenInBrowserAsync(url);
    }

    private async void OnSsoReopen(object sender, RoutedEventArgs e)
    {
        if (_ssoUrl is { } url)
            await OpenInBrowserAsync(url);
    }

    private static async Task OpenInBrowserAsync(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http"))
            return;
        if (App.UiTestBrowser is { } file)
        {
            await File.AppendAllTextAsync(file, url + "\n");
            return;
        }
        await Links.OpenAsync(uri);
    }

    private void ShowSsoWaiting(bool waiting)
    {
        SsoWaiting.Visibility = waiting ? Visibility.Visible : Visibility.Collapsed;
        SsoRing.IsActive = waiting;
        SsoContinueButton.Visibility = SsoIdentifierBox.Visibility = waiting ? Visibility.Collapsed : Visibility.Visible;
    }

    /// <summary>Runs until the browser comes back; the page may have moved on by then.</summary>
    private async Task WaitForSsoAsync(string loginId)
    {
        try
        {
            var result = await App.Core.BitwardenWaitForSsoAsync(loginId);
            if (_loginId == loginId)
            {
                App.Window.BringToFront();
                await HandleAsync(result);
            }
        }
        catch (CoreException ex)
        {
            if (_loginId != loginId || ex.Code == ErrorCode.Cancelled)
                return;
            _loginId = null;
            _ssoUrl = null;
            Error.Message = Dialogs.Describe(ex);
            Error.IsOpen = true;
            ShowSsoWaiting(false);
        }
    }

    private static string PolicyDescription(MasterPasswordPolicy? policy)
    {
        var rules = new List<string>();
        var minLength = Math.Max(12, (int)(policy?.MinLength ?? 0));
        rules.Add($"at least {minLength} characters");
        if (policy is not null)
        {
            if (policy.RequireUpper)
                rules.Add("an upper-case letter");
            if (policy.RequireLower)
                rules.Add("a lower-case letter");
            if (policy.RequireNumbers)
                rules.Add("a number");
            if (policy.RequireSpecial)
                rules.Add("a special character (!@#$%^&*)");
        }
        var text = "Required: " + string.Join(", ", rules) + ".";
        if (policy is { MinComplexity: > 0 })
            text += $" Your organization also asks for a strong password (strength {policy.MinComplexity} of 4).";
        return text;
    }

    private void OnSetPasswordSubmitted(object? sender, EventArgs e) => OnSetPassword(sender!, new RoutedEventArgs());

    private async void OnSetPassword(object sender, RoutedEventArgs e)
    {
        if (_loginId is not { } id)
            return;
        if (!NewPassword.Buffer.SameTextAs(ConfirmPassword.Buffer))
        {
            Error.Message = "The passwords don't match.";
            Error.IsOpen = true;
            ConfirmPassword.Focus(FocusState.Programmatic);
            return;
        }
        var hint = HintBox.Text.Trim();
        await RunAsync(async () =>
        {
            var result = await App.Core.BitwardenSetPasswordAsync(id, NewPassword.Buffer, hint);
            NewPassword.Clear();
            ConfirmPassword.Clear();
            await HandleAsync(result);
        });
    }

    private void OnTrustOtherDevice(object sender, RoutedEventArgs e) => AnswerDeviceTrust(DeviceTrustMethod.OtherDevice);

    private void OnTrustAdmin(object sender, RoutedEventArgs e) => AnswerDeviceTrust(DeviceTrustMethod.Admin);

    private void OnTrustPassword(object sender, RoutedEventArgs e) => AnswerDeviceTrust(DeviceTrustMethod.MasterPassword);

    private async void AnswerDeviceTrust(DeviceTrustMethod method)
    {
        if (_loginId is not { } id)
            return;
        var remember = TrustDeviceBox.IsChecked == true;
        await RunAsync(async () => await HandleAsync(await App.Core.BitwardenDeviceTrustAsync(id, method, remember)));
    }

    private async void OnConfirmKeyConnector(object sender, RoutedEventArgs e)
    {
        if (_loginId is not { } id)
            return;
        await RunAsync(async () => await HandleAsync(await App.Core.BitwardenConfirmKeyConnectorAsync(id)));
    }

    // ---- two-step login ----

    private static string ProviderName(TwoFactorProvider p) => p switch
    {
        TwoFactorProvider.Authenticator => "Authenticator app",
        TwoFactorProvider.Email => "E-mail",
        TwoFactorProvider.Duo => "Duo",
        TwoFactorProvider.OrganizationDuo => "Duo (organization)",
        TwoFactorProvider.Yubikey => "YubiKey OTP",
        TwoFactorProvider.Webauthn => "Security key (FIDO2)",
        TwoFactorProvider.RecoveryCode => "Recovery code",
        _ => p.ToString(),
    };

    private async Task ShowTwoFactorAsync(TwoFactorChallenge challenge)
    {
        var shown = challenge.Providers.ToList();
        // A recovery code turns two-step login off and logs in (always offered, as Bitwarden does).
        shown.Add(new TwoFactorOption { Provider = TwoFactorProvider.RecoveryCode });
        _options = shown;
        var keep = ProviderBox.SelectedIndex;
        ProviderBox.ItemsSource = _options.Select(o => ProviderName(o.Provider)).ToList();
        ProviderBox.Visibility = Visibility.Visible;
        ShowStep(TwoFactorPanel);
        ProviderBox.SelectedIndex = keep >= 0 && keep < _options.Count ? keep : 0;
        await UpdateProviderAsync();
    }

    private TwoFactorOption? Selected =>
        ProviderBox.SelectedIndex >= 0 && ProviderBox.SelectedIndex < _options.Count ? _options[ProviderBox.SelectedIndex] : null;

    private async void OnProviderChanged(object sender, SelectionChangedEventArgs e) => await UpdateProviderAsync();

    private async Task UpdateProviderAsync()
    {
        if (Selected is not { } option)
            return;
        CodeBox.Text = "";
        Error.IsOpen = false;
        DuoButton.Visibility = Visibility.Collapsed;
        SendEmailLink.Visibility = Visibility.Collapsed;
        CodeBox.Visibility = Visibility.Visible;
        RememberBox.Visibility = option.Provider == TwoFactorProvider.RecoveryCode ? Visibility.Collapsed : Visibility.Visible;
        CodeBox.Header = "Code";
        switch (option.Provider)
        {
            case TwoFactorProvider.Authenticator:
                ProviderHelp.Text = "Enter the 6-digit code from your authenticator app.";
                break;
            case TwoFactorProvider.Email:
                ProviderHelp.Text = $"Enter the code sent to {option.Detail}.";
                SendEmailLink.Visibility = Visibility.Visible;
                if (!_emailSent)
                {
                    _emailSent = true;
                    await SendEmailAsync();
                }
                break;
            case TwoFactorProvider.Yubikey:
                ProviderHelp.Text = "Insert your YubiKey, click the box below and touch the key.";
                CodeBox.Header = "YubiKey OTP";
                break;
            case TwoFactorProvider.Duo or TwoFactorProvider.OrganizationDuo:
                ProviderHelp.Text = "Open Duo and approve the login in your browser; Passw0rd then continues by itself (if the browser asks, let it open Passw0rd). If nothing happens, copy the address of the browser's last page and paste it here.";
                DuoButton.Visibility = option.AuthUrl.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
                CodeBox.Header = "Duo result";
                break;
            case TwoFactorProvider.Webauthn:
                ProviderHelp.Text = "Use your security key, or a passkey on this device or your phone. Select Continue, then follow the Windows prompt.";
                CodeBox.Visibility = Visibility.Collapsed;
                ContinueButton.Focus(FocusState.Programmatic);
                break;
            case TwoFactorProvider.RecoveryCode:
                ProviderHelp.Text = "Enter the recovery code you saved when you turned on two-step login. Using it turns two-step login off for the account.";
                CodeBox.Header = "Recovery code";
                break;
            default:
                ProviderHelp.Text = "This method is not supported. Choose another one.";
                CodeBox.Visibility = Visibility.Collapsed;
                break;
        }
        if (CodeBox.Visibility == Visibility.Visible)
            CodeBox.Focus(FocusState.Programmatic);
    }

    private async Task SendEmailAsync()
    {
        if (_loginId is not { } id)
            return;
        await RunAsync(async () =>
        {
            await App.Core.BitwardenSendCodeAsync(id, newDevice: false);
            Notice.Message = "Code sent. Check your e-mail.";
            Notice.IsOpen = true;
        });
    }

    private async void OnSendEmail(object sender, RoutedEventArgs e) => await SendEmailAsync();

    private async void OnOpenDuo(object sender, RoutedEventArgs e)
    {
        if (Selected is { AuthUrl.Length: > 0 } option && Uri.TryCreate(option.AuthUrl, UriKind.Absolute, out var uri) && uri.Scheme == "https")
            await Links.OpenAsync(uri);
    }

    private static bool IsDuo(TwoFactorOption option) =>
        option.Provider is TwoFactorProvider.Duo or TwoFactorProvider.OrganizationDuo;

    /// <summary>
    /// Windows handed over the "bitwarden://duo-callback" link that Duo's last page opened (see
    /// <see cref="DuoCallback"/>). Returns false when no login is waiting for Duo.
    /// </summary>
    private bool OnDuoCallback(Uri uri)
    {
        if (_loginId is not { } id || Selected is not { } option || !IsDuo(option) || TwoFactorPanel.Visibility != Visibility.Visible)
            return false;
        // The core turns the link into the server's "code|state" token, and checks it.
        SubmitTwoFactor(id, option, uri.OriginalString);
        return true;
    }

    private async void SubmitTwoFactor(string id, TwoFactorOption option, string code)
    {
        var remember = RememberBox.IsChecked == true;
        await RunAsync(async () => await HandleAsync(await App.Core.BitwardenTwoFactorAsync(id, option.Provider, code, remember)));
    }

    private async void OnContinue(object sender, RoutedEventArgs e)
    {
        if (_loginId is not { } id || Selected is not { } option)
            return;
        if (option.Provider == TwoFactorProvider.Webauthn)
        {
            // The core shows the Windows security key dialog, owned by this window.
            var rememberKey = RememberBox.IsChecked == true;
            await RunAsync(async () => await HandleAsync(await App.Core.BitwardenWebAuthnAsync(id, App.Window.Hwnd, rememberKey)));
            return;
        }
        // A pasted Duo result is parsed by the core.
        var code = CodeBox.Text.Trim();
        if (!IsDuo(option) && option.Provider != TwoFactorProvider.RecoveryCode)
            code = code.Replace(" ", "", StringComparison.Ordinal);
        if (code.Length == 0)
        {
            CodeBox.Focus(FocusState.Programmatic);
            return;
        }
        SubmitTwoFactor(id, option, code);
    }

    private void OnCodeKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
            OnContinue(sender, new RoutedEventArgs());
    }

    // ---- new device ----

    private async void OnVerifyDevice(object sender, RoutedEventArgs e)
    {
        if (_loginId is not { } id)
            return;
        var code = DeviceCodeBox.Text.Trim();
        if (code.Length == 0)
        {
            DeviceCodeBox.Focus(FocusState.Programmatic);
            return;
        }
        await RunAsync(async () => await HandleAsync(await App.Core.BitwardenNewDeviceCodeAsync(id, code)));
    }

    private void OnDeviceCodeKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
            OnVerifyDevice(sender, new RoutedEventArgs());
    }

    private async void OnResendDeviceCode(object sender, RoutedEventArgs e)
    {
        if (_loginId is not { } id)
            return;
        await RunAsync(async () =>
        {
            await App.Core.BitwardenSendCodeAsync(id, newDevice: true);
            Notice.Message = "A new code is on its way.";
            Notice.IsOpen = true;
        });
    }

    private async void OnCancel(object sender, RoutedEventArgs e)
    {
        Password.Clear();
        if (_loginId is { } id)
        {
            _loginId = null;
            try
            {
                await App.Core.BitwardenCancelLoginAsync(id);
            }
            catch (CoreException)
            {
                // Already gone.
            }
        }
        App.Window.ShowState();
    }
}
