using System.Collections.Specialized;
using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;
using Passw0rd.Platform;

namespace Passw0rd.App.Views;

/// <summary>A row of the save-to or sign-in list.</summary>
public sealed class PasskeyChoiceRow(string glyph, string title, string detail, bool replaces = false)
{
    public const string NewGlyph = "\uE710";
    public const string AccountGlyph = "\uE77B";

    public string Glyph { get; } = glyph;

    public string Title { get; } = title;

    public string Detail { get; } = detail;

    public bool HasDetail => Detail.Length > 0;

    /// <summary>Saving here overwrites the login's current passkey.</summary>
    public bool Replaces { get; } = replaces;
}

/// <summary>
/// The window a passkey request from Windows shows, owned by the browser window that asked:
/// saving a new passkey (which vault, a new login or one of the site's logins) or signing in
/// (which passkey). Locked vaults can be unlocked here. Closing it cancels the request.
/// </summary>
public sealed partial class PasskeyWindow : Window
{
    private static PasskeyWindow? s_open;

    /// <summary>A passkey request is waiting for the user.</summary>
    internal static bool IsOpen => s_open is not null;

    private enum UnlockMode { Hello, Password, Pin }

    private readonly record struct VaultSummary(string Id, bool Unlocked, string Name, string Path, VaultKind Kind, bool HelloEnabled, bool PinEnabled);

    private readonly PasskeySession _session;
    private readonly HashSet<string> _helloAutoPrompted = [];
    private List<VaultInfo> _locked = [];
    private List<VaultInfo> _targets = [];
    private List<PasskeyChoice> _targetLogins = [];
    private List<PasskeyChoice> _signInChoices = [];
    private List<VaultSummary> _renderedVaults = [];
    private UnlockMode _unlockMode = UnlockMode.Password;
    private bool _helloChecked;
    private bool _helloAvailable;
    private bool _activated;
    private bool _busy;
    private bool _closed;
    private bool _syncingPickers;
    private bool _vaultsRefreshQueued;

    internal static void Open(PasskeySession session)
    {
        s_open?.Close();
        var window = new PasskeyWindow(session);
        s_open = window;
        window.Place(session.Call.CallerWindow);
        window.Activate();
    }

    private PasskeyWindow(PasskeySession session)
    {
        InitializeComponent();
        _session = session;
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(TitleBar);
        ThemeService.ApplyTo(this);
        AppWindow.SetIcon("Assets/AppIcon.ico");
        if (AppWindow.Presenter is OverlappedPresenter p)
        {
            p.IsMaximizable = false;
            p.IsMinimizable = false;
        }
        CaptureProtection.Apply(this, App.Settings.Current.CaptureProtection);
        Activated += OnActivated;
        App.Vaults.Vaults.CollectionChanged += OnVaultsChanged;
        session.Ended += (_, _) => DispatcherQueue.TryEnqueue(CloseOnce);
        AppWindow.Closing += (_, _) => ReturnFocusToCaller();
        Closed += (_, _) =>
        {
            _closed = true;
            App.Vaults.Vaults.CollectionChanged -= OnVaultsChanged;
            if (s_open == this)
                s_open = null;
            if (!_session.IsEnded)
                EndUnanswered();
        };
        _ = ShowAsync(fetch: false, resetExpander: true);
    }

    private nint Hwnd => WinRT.Interop.WindowNative.GetWindowHandle(this);

    private void CloseOnce()
    {
        if (_closed)
            return;
        ReturnFocusToCaller();
        Close();
    }

    /// <summary>
    /// Hands activation back to the browser before this window goes away. The browser keeps its
    /// window disabled while its WebAuthn request runs, so Windows would skip it and activate
    /// whatever app lies behind it. Only while Passw0rd still has the focus: never pulls the user
    /// away from an app they switched to.
    /// </summary>
    private void ReturnFocusToCaller()
    {
        var caller = _session.Call.CallerWindow;
        if (caller == 0 || !IsWindow(caller))
            return;
        _ = GetWindowThreadProcessId(GetForegroundWindow(), out var foregroundProcess);
        var ours = foregroundProcess == (uint)Environment.ProcessId;
        var handedOver = ours && SetForegroundWindow(caller);
        PasskeyPlugin.Trace?.Invoke($"window closing: foreground ours {ours}, handed to caller {handedOver}");
    }

    /// <summary>Owned by the browser window, centered over it.</summary>
    private void Place(nint owner)
    {
        var scale = GetDpiForWindow(Hwnd) / 96.0;
        var (width, height) = ((int)(460 * scale), (int)(600 * scale));
        AppWindow.Resize(new Windows.Graphics.SizeInt32(width, height));
        if (owner == 0)
            return;
        _ = SetWindowLongPtrW(Hwnd, GwlpHwndParent, owner);
        if (GetWindowRect(owner, out var r))
        {
            var x = Math.Max(0, ((r.Left + r.Right) / 2) - (width / 2));
            var y = Math.Max(0, ((r.Top + r.Bottom) / 2) - (height / 2));
            AppWindow.Move(new Windows.Graphics.PointInt32(x, y));
        }
    }

    /// <summary>Closing without an answer: an excluded passkey is reported as such, anything else as cancelled.</summary>
    private void EndUnanswered()
    {
        if (_session.IsCreate && _session.Request.Excluded is not null)
            _session.Fail(PasskeyPlugin.Exists, "The account has a passkey already.");
        else if (!_session.IsCreate && _session.Request.Choices.Count == 0 && _locked.Count == 0)
            _session.Fail(PasskeyPlugin.NotFound, "No passkey for the site.");
        else
            _session.Cancel();
    }

    /// <summary>Shows a message in an InfoBar, or hides it (closed InfoBars still take up room).</summary>
    private static void ShowMessage(Microsoft.UI.Xaml.Controls.InfoBar bar, string? message)
    {
        bar.Message = message ?? "";
        bar.IsOpen = message is not null;
        bar.Visibility = message is null ? Visibility.Collapsed : Visibility.Visible;
    }

    private static List<VaultSummary> SnapshotVaults(IReadOnlyList<VaultInfo> vaults) =>
        vaults.Select(v => new VaultSummary(v.Id, v.Unlocked, v.Name, v.Path, v.Kind, v.HelloEnabled, v.PinEnabled)).ToList();

    private static HashSet<string> UnlockedIds(IEnumerable<VaultSummary> vaults) =>
        vaults.Where(v => v.Unlocked).Select(v => v.Id).ToHashSet();

    private static string VaultListName(List<VaultInfo> vaults, string vaultId, string fallback) =>
        vaults.FirstOrDefault(v => v.Id == vaultId) is { } v ? ShellPage.ListName(v) : fallback;

    private void OnVaultsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (_closed || _busy || _vaultsRefreshQueued)
            return;
        _vaultsRefreshQueued = true;
        DispatcherQueue.TryEnqueue(() =>
        {
            _vaultsRefreshQueued = false;
            if (_closed || _busy)
                return;
            var current = SnapshotVaults(App.Vaults.Vaults);
            if (current.SequenceEqual(_renderedVaults))
                return;
            var unlockedChanged = !UnlockedIds(_renderedVaults).SetEquals(UnlockedIds(current));
            _ = ShowAsync(fetch: unlockedChanged);
        });
    }

    private async Task ShowAsync(bool fetch, string? preferTargetVaultId = null, bool resetExpander = false)
    {
        try
        {
            if (fetch)
                _session.Request = await App.Core.PasskeyChoicesAsync(_session.Request.RequestId);
            var vaults = App.Vaults.Vaults.ToList();
            if (!_helloChecked && vaults.Any(v => !v.Unlocked && v.HelloEnabled))
            {
                _helloChecked = true;
                try
                {
                    _helloAvailable = (await App.Core.GetHelloStatusAsync()).Available;
                }
                catch (CoreException)
                {
                    _helloAvailable = false;
                }
                vaults = App.Vaults.Vaults.ToList();
            }
            if (_closed)
                return;
            Render(vaults, preferTargetVaultId, resetExpander);
        }
        catch (CoreException ex)
        {
            if (!_closed)
                ShowError(Dialogs.Describe(ex));
        }
    }

    private void Render(List<VaultInfo> vaults, string? preferTargetVaultId = null, bool resetExpander = false)
    {
        _renderedVaults = SnapshotVaults(vaults);
        var r = _session.Request;
        var prevLocked = SelectedLocked;
        _locked = vaults.Where(v => !v.Unlocked).ToList();
        Heading.Text = _session.IsCreate ? "Save a passkey" : "Sign in with a passkey";

        // The site card: the RP ID (the domain the browser vouched for), then the site's own name
        // when it differs and, when saving, the account.
        Site.Text = r.RpId;
        var details = new List<string>();
        if (r.RpName.Length > 0 && !string.Equals(r.RpName, r.RpId, StringComparison.OrdinalIgnoreCase))
            details.Add(r.RpName);
        if (_session.IsCreate && r.UserName.Length > 0)
            details.Add(r.UserDisplayName.Length > 0 && r.UserDisplayName != r.UserName ? $"{r.UserDisplayName} ({r.UserName})" : r.UserName);
        Account.Text = string.Join(" · ", details);
        Account.Visibility = Account.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        ShowMessage(Notice, null);

        // Unlocking: the main task when every vault is locked, otherwise folded away.
        UnlockExpander.Visibility = _locked.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (_locked.Count > 0)
        {
            var allLocked = _locked.Count == vaults.Count;
            var which = _locked.Count == 1 ? ShellPage.ListName(_locked[0]) : allLocked ? "a vault" : "another vault";
            UnlockHeader.Text = allLocked
                ? $"Unlock {which} to continue"
                : _session.IsCreate ? $"Unlock {which} to save there" : $"Unlock {which} to look there too";
            if (allLocked || resetExpander)
                UnlockExpander.IsExpanded = allLocked;
            LockedVaultBox.Visibility = _locked.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
            var lockedIndex = prevLocked is null ? -1 : _locked.FindIndex(v => v.Id == prevLocked.Id);
            if (lockedIndex < 0)
                lockedIndex = 0;
            _syncingPickers = true;
            try
            {
                LockedVaultBox.ItemsSource = _locked;
                LockedVaultBox.SelectedIndex = lockedIndex;
            }
            finally
            {
                _syncingPickers = false;
            }
            ApplySelectedLocked(resetMode: prevLocked?.Id != SelectedLocked?.Id);
        }
        else
        {
            _syncingPickers = true;
            try
            {
                LockedVaultBox.ItemsSource = null;
            }
            finally
            {
                _syncingPickers = false;
            }
        }

        if (_session.IsCreate)
            RenderCreate(r, vaults, preferTargetVaultId);
        else
            RenderSignIn(r, vaults);
    }

    private void RenderCreate(PasskeyRequest r, List<VaultInfo> vaults, string? preferTargetVaultId)
    {
        ConfirmButton.Content = "Save passkey";
        if (r.Excluded is { } excluded)
        {
            // The site already knows a passkey of this account (WebAuthn's excludeCredentials).
            ShowMessage(Notice, $"You already have a passkey for this account in {VaultListName(vaults, excluded.VaultId, excluded.VaultName)} ({excluded.ItemName}). The site doesn't need another one.");
            CreatePanel.Visibility = Visibility.Collapsed;
            UnlockExpander.Visibility = Visibility.Collapsed;
            ConfirmButton.Visibility = Visibility.Collapsed;
            CancelButton.Content = "Close";
            return;
        }
        var keepId = preferTargetVaultId ?? SelectedTarget?.Id;
        _targets = vaults.Where(v => v.Unlocked).ToList();
        CreatePanel.Visibility = _targets.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ConfirmButton.IsEnabled = _targets.Count > 0;
        if (_targets.Count == 0)
        {
            _syncingPickers = true;
            try
            {
                TargetVaultBox.ItemsSource = null;
            }
            finally
            {
                _syncingPickers = false;
            }
            return;
        }
        // With one vault the new-login row names it; a box with a single choice only adds noise.
        TargetVaultBox.Visibility = _targets.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
        var targetIndex = keepId is null ? -1 : _targets.FindIndex(v => v.Id == keepId);
        if (targetIndex < 0)
            targetIndex = 0;
        _syncingPickers = true;
        try
        {
            TargetVaultBox.ItemsSource = _targets;
            TargetVaultBox.SelectedIndex = targetIndex;
        }
        finally
        {
            _syncingPickers = false;
        }
        ShowTargetLogins();
    }

    private void ShowTargetLogins()
    {
        if (SelectedTarget is not { } vault)
            return;
        _targetLogins = _session.Request.Choices.Where(c => c.VaultId == vault.Id).ToList();
        var r = _session.Request;
        var newName = r.RpName.Length > 0 ? r.RpName : r.RpId;
        var rows = new List<PasskeyChoiceRow> { new(PasskeyChoiceRow.NewGlyph, "New login", $"{newName} · {ShellPage.ListName(vault)}") };
        rows.AddRange(_targetLogins.Select(c =>
            new PasskeyChoiceRow(PasskeyChoiceRow.AccountGlyph, c.ItemName, c.UserName.Length > 0 ? c.UserName : "No username", c.HasPasskey)));
        TargetList.ItemsSource = rows;
        TargetList.SelectedIndex = 0;
    }

    private void OnTargetChanged(object sender, Microsoft.UI.Xaml.Controls.SelectionChangedEventArgs e) =>
        ConfirmButton.Content = TargetList.SelectedItem is PasskeyChoiceRow { Replaces: true } ? "Replace passkey" : "Save passkey";

    private void RenderSignIn(PasskeyRequest r, List<VaultInfo> vaults)
    {
        ConfirmButton.Content = "Sign in";
        var rank = new Dictionary<string, int>(vaults.Count);
        for (var i = 0; i < vaults.Count; i++)
            rank[vaults[i].Id] = i;
        _signInChoices = r.Choices
            .OrderBy(c => rank.GetValueOrDefault(c.VaultId, int.MaxValue))
            .ToList();
        var rows = _signInChoices
            .Select(c =>
            {
                var vaultName = VaultListName(vaults, c.VaultId, c.VaultName);
                return c.UserName.Length > 0
                    ? new PasskeyChoiceRow(PasskeyChoiceRow.AccountGlyph, c.UserName, $"{c.ItemName} · {vaultName}")
                    : new PasskeyChoiceRow(PasskeyChoiceRow.AccountGlyph, c.ItemName, vaultName);
            })
            .ToList();
        SignInList.ItemsSource = rows;
        SignInPanel.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (rows.Count > 0)
            SignInList.SelectedIndex = 0;
        ConfirmButton.IsEnabled = rows.Count > 0;
        Empty.Text = _locked.Count > 0
            ? $"No passkey for {r.RpId} in your unlocked vaults."
            : $"Passw0rd has no passkey for {r.RpId}.";
        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CancelButton.Content = rows.Count == 0 && _locked.Count == 0 ? "Close" : "Cancel";
    }

    private void ShowError(string message) => ShowMessage(Error, message);

    private void SetBusy(bool busy)
    {
        _busy = busy;
        Busy.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        ConfirmButton.IsEnabled = UnlockButton.IsEnabled = HelloPrimaryButton.IsEnabled = HelloButton.IsEnabled = !busy;
        LockedVaultBox.IsEnabled = PasswordLink.IsEnabled = PinLink.IsEnabled = !busy;
        if (busy)
            ShowMessage(Error, null);
    }

    // ---- unlocking ----

    private VaultInfo? SelectedLocked =>
        LockedVaultBox.SelectedIndex >= 0 && LockedVaultBox.SelectedIndex < _locked.Count ? _locked[LockedVaultBox.SelectedIndex] : null;

    private VaultInfo? SelectedTarget =>
        TargetVaultBox.SelectedIndex >= 0 && TargetVaultBox.SelectedIndex < _targets.Count ? _targets[TargetVaultBox.SelectedIndex] : null;

    private void OnActivated(object sender, WindowActivatedEventArgs args)
    {
        _activated = args.WindowActivationState != WindowActivationState.Deactivated;
        if (_activated)
            TryAutoPromptHello();
    }

    private bool ShouldPreferHello(VaultInfo? vault) =>
        _helloAvailable && vault is not null && App.Settings.ShouldPreferWindowsHello(vault);

    private void OnLockedVaultChanged(object sender, Microsoft.UI.Xaml.Controls.SelectionChangedEventArgs e)
    {
        if (_syncingPickers)
            return;
        ApplySelectedLocked(resetMode: true);
    }

    private void ApplySelectedLocked(bool resetMode)
    {
        var vault = SelectedLocked;
        if (resetMode)
            _unlockMode = ShouldPreferHello(vault) ? UnlockMode.Hello : UnlockMode.Password;
        UpdateSecretMode(clearSecret: resetMode);
        TryAutoPromptHello();
    }

    private bool _secureDesktopActive;

    private bool AskOnSecureDesktop => _unlockMode == UnlockMode.Password && App.Settings.UseSecureDesktopForUnlockOf(SelectedLocked);
    private bool UseSecureDesktop => AskOnSecureDesktop || (_unlockMode == UnlockMode.Password && _secureDesktopActive);

    private void OnUsePassword(object sender, RoutedEventArgs e)
    {
        _unlockMode = UnlockMode.Password;
        UpdateSecretMode();
        if (!UseSecureDesktop)
            Secret.Focus(FocusState.Programmatic);
    }

    private void OnUsePin(object sender, RoutedEventArgs e)
    {
        _unlockMode = UnlockMode.Pin;
        UpdateSecretMode();
        Secret.Focus(FocusState.Programmatic);
    }

    private void UpdateSecretMode(bool clearSecret = true)
    {
        var vault = SelectedLocked;
        var helloUsable = _helloAvailable && vault?.HelloEnabled == true;
        var helloMode = _unlockMode == UnlockMode.Hello && helloUsable;
        if (!helloMode && _unlockMode == UnlockMode.Hello)
            _unlockMode = UnlockMode.Password;
        if (_unlockMode == UnlockMode.Pin && vault?.PinEnabled != true)
            _unlockMode = UnlockMode.Password;
        if (clearSecret)
            Secret.ReleaseBuffer();
        var sd = !helloMode && UseSecureDesktop;
        var showSecret = !helloMode && !sd;
        Secret.IsEnabled = showSecret;
        SecretRow.Visibility = showSecret ? Visibility.Visible : Visibility.Collapsed;
        SecureDesktopButton.Visibility = _unlockMode == UnlockMode.Password ? Visibility.Visible : Visibility.Collapsed;
        SecureDesktopCard.Visibility = sd ? Visibility.Visible : Visibility.Collapsed;
        if (sd)
        {
            SecureDesktopDetail.Text = _secureDesktopActive && !AskOnSecureDesktop
                ? "Normal-window input is closed while you type on the isolated Windows secure desktop."
                : "Your master password will be entered on the isolated Windows secure desktop.";
        }
        Secret.Header = _unlockMode == UnlockMode.Pin ? "PIN" : "Master password";
        UnlockButton.Content = sd ? "Unlock on secure desktop" : "Unlock";
        UnlockButton.Visibility = helloMode ? Visibility.Collapsed : Visibility.Visible;
        HelloPrimaryButton.Visibility = helloMode ? Visibility.Visible : Visibility.Collapsed;
        HelloButton.Visibility = !helloMode && helloUsable ? Visibility.Visible : Visibility.Collapsed;
        PasswordLink.Visibility = _unlockMode != UnlockMode.Password ? Visibility.Visible : Visibility.Collapsed;
        PinLink.Visibility = _unlockMode != UnlockMode.Pin && vault?.PinEnabled == true ? Visibility.Visible : Visibility.Collapsed;
        UnlockLinks.Visibility = PasswordLink.Visibility == Visibility.Visible || PinLink.Visibility == Visibility.Visible
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void OnUnlockExpanderExpanding(Microsoft.UI.Xaml.Controls.Expander sender, Microsoft.UI.Xaml.Controls.ExpanderExpandingEventArgs args) =>
        TryAutoPromptHello(expanding: true);

    private void TryAutoPromptHello(bool expanding = false)
    {
        if (_closed || _busy || !_activated || !(expanding || UnlockExpander.IsExpanded) || _unlockMode != UnlockMode.Hello)
            return;
        if (SelectedLocked is not { } vault || !ShouldPreferHello(vault))
            return;
        if (!_helloAutoPrompted.Add(vault.Id))
            return;
        _ = UnlockAsync(vault.Id, () => App.Core.UnlockWithHelloAsync(vault.Id, Hwnd), isHello: true);
    }

    private void OnSecretSubmitted(object? sender, EventArgs e) => OnUnlock(sender!, new RoutedEventArgs());

    private async void OnSecureDesktop(object sender, RoutedEventArgs e)
    {
        if (_busy || SelectedLocked is not { } vault)
            return;
        await UnlockOnSecureDesktopAsync(vault);
    }

    private async void OnUnlock(object sender, RoutedEventArgs e)
    {
        if (_busy || SelectedLocked is not { } vault)
            return;
        if (UseSecureDesktop)
        {
            await UnlockOnSecureDesktopAsync(vault);
            return;
        }
        if (Secret.Length == 0)
            return;
        var buffer = Secret.Buffer;
        await UnlockAsync(vault.Id, () => _unlockMode == UnlockMode.Pin ? App.Core.UnlockWithPinAsync(vault.Id, buffer) : App.Core.UnlockWithPasswordAsync(vault.Id, buffer));
    }

    private async Task UnlockOnSecureDesktopAsync(VaultInfo vault)
    {
        _secureDesktopActive = true;
        Secret.ReleaseBuffer();
        UpdateSecretMode(clearSecret: false);
        SetBusy(true);
        SecureInputBuffer typed;
        try
        {
            typed = await App.Core.PromptSecureDesktopAsync(
                "Unlock " + vault.Name,
                $"Type the master password for {vault.Name}.",
                ((FrameworkElement)Content).ActualTheme == ElementTheme.Dark);
        }
        catch (CoreException ex)
        {
            _secureDesktopActive = false;
            if (!_closed)
            {
                SetBusy(false);
                UpdateSecretMode(clearSecret: false);
                if (ex.Code != ErrorCode.Cancelled)
                    ShowError(Dialogs.Describe(ex));
                if (!UseSecureDesktop)
                    Secret.Focus(FocusState.Programmatic);
            }
            return;
        }
        using (typed)
        {
            if (_closed || SelectedLocked?.Id != vault.Id)
            {
                _secureDesktopActive = false;
                if (!_closed)
                {
                    SetBusy(false);
                    UpdateSecretMode(clearSecret: false);
                }
                return;
            }
            await UnlockAsync(vault.Id, () => App.Core.UnlockWithPasswordAsync(vault.Id, typed, Hwnd, requireSecureDesktop: true));
        }
    }

    private async void OnHello(object sender, RoutedEventArgs e)
    {
        if (!_busy && SelectedLocked is { } vault)
            await UnlockAsync(vault.Id, () => App.Core.UnlockWithHelloAsync(vault.Id, Hwnd), isHello: true);
    }

    private async Task UnlockAsync(string vaultId, Func<Task<VaultInfo>> unlock, bool isHello = false)
    {
        SetBusy(true);
        try
        {
            var info = await unlock();
            App.Vaults.Publish(info);
            if (_closed)
                return;
            Secret.Clear();
            // Unlocking verified the user for this request, too.
            await ShowAsync(fetch: true, preferTargetVaultId: vaultId, resetExpander: true);
        }
        catch (CoreException ex)
        {
            if (isHello && ex.Code != ErrorCode.Cancelled)
            {
                if (ex.Code == ErrorCode.Unsupported)
                    _helloAvailable = false;
                try
                {
                    await App.Vaults.ReloadAsync(vaultId);
                }
                catch (CoreException)
                {
                    // Keep existing vault state if reloading fails.
                }
                if (_closed)
                    return;
                Secret.Clear();
                Render(App.Vaults.Vaults.ToList());
                _unlockMode = SelectedLocked?.PinEnabled == true ? UnlockMode.Pin : UnlockMode.Password;
                UpdateSecretMode();
                ShowError(ex.Code == ErrorCode.AuthenticationFailed
                    ? !string.IsNullOrWhiteSpace(ex.Message) ? ex.Message : "Windows Hello couldn't unlock this vault. Unlock with your master password instead."
                    : Dialogs.Describe(ex));
            }
            else if (_unlockMode == UnlockMode.Pin && ex.Code is ErrorCode.PinDisabled or ErrorCode.InvalidArgument)
            {
                try
                {
                    await App.Vaults.ReloadAsync(vaultId);
                }
                catch (CoreException)
                {
                    // Keep existing vault state if reloading fails.
                }
                if (_closed)
                    return;
                Secret.Clear();
                Render(App.Vaults.Vaults.ToList());
                if (SelectedLocked?.PinEnabled != true)
                    _unlockMode = UnlockMode.Password;
                UpdateSecretMode();
                ShowError(Dialogs.Describe(ex));
            }
            else if (!_closed)
            {
                Secret.Clear();
                if (ex.Code != ErrorCode.Cancelled)
                    ShowError(Dialogs.Describe(ex));
            }
        }
        finally
        {
            _secureDesktopActive = false;
            if (!_closed)
            {
                SetBusy(false);
                UpdateSecretMode(clearSecret: false);
                if (_session.IsCreate)
                    ConfirmButton.IsEnabled = _targets.Count > 0;
                else
                    ConfirmButton.IsEnabled = _signInChoices.Count > 0;
            }
        }
    }

    // ---- answering ----

    private void OnTargetVaultChanged(object sender, Microsoft.UI.Xaml.Controls.SelectionChangedEventArgs e)
    {
        if (!_syncingPickers)
            ShowTargetLogins();
    }

    private void OnChoiceDoubleTapped(object sender, DoubleTappedRoutedEventArgs e) => OnConfirm(sender, new RoutedEventArgs());

    /// <summary>The vault, item, and (for sign-in) passkey credential ID the user chose, or null.</summary>
    private (string VaultId, string ItemId, string CredentialId)? Choice()
    {
        if (_session.IsCreate)
        {
            if (SelectedTarget is not { } target)
                return null;
            var index = TargetList.SelectedIndex;
            return index <= 0 || index > _targetLogins.Count ? (target.Id, "", "") : (target.Id, _targetLogins[index - 1].ItemId, "");
        }
        var i = SignInList.SelectedIndex;
        return i >= 0 && i < _signInChoices.Count ? (_signInChoices[i].VaultId, _signInChoices[i].ItemId, _signInChoices[i].CredentialId) : null;
    }

    private async void OnConfirm(object sender, RoutedEventArgs e)
    {
        if (_busy || Choice() is not { } choice)
            return;
        SetBusy(true);
        try
        {
            var r = _session.Request;
            if (r.UserVerification && !r.UserVerified)
                _session.Request = r = await App.Core.PasskeyVerifyUserAsync(r.RequestId, Hwnd);
            var response = await App.Core.PasskeyFinishAsync(r.RequestId, choice.VaultId, choice.ItemId, choice.CredentialId);
            if (_session.IsCreate)
                App.Vaults.NotifyContentChanged(choice.VaultId);
            _session.Complete(response);
        }
        catch (CoreException ex)
        {
            // A cancelled Windows Hello prompt leaves the choice open.
            if (ex.Code != ErrorCode.Cancelled)
                ShowError(Dialogs.Describe(ex));
        }
        finally
        {
            if (!_closed)
                SetBusy(false);
        }
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        EndUnanswered();
        CloseOnce();
    }

    // ---- Win32 ----

    private const int GwlpHwndParent = -8;

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left, Top, Right, Bottom;
    }

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint hwnd);

    [LibraryImport("user32.dll")]
    private static partial nint SetWindowLongPtrW(nint hwnd, int index, nint value);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(nint hwnd, out Rect rect);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hwnd);

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint hwnd, out uint processId);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hwnd);
}
