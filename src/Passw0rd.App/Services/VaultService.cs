using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Dispatching;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>
/// UI-thread view of the vaults open in the core: which exist, which is current, lock state.
/// All mutations of core state go through the core; this class mirrors the results.
/// </summary>
public sealed partial class VaultService : ObservableObject
{
    private readonly DispatcherQueue _ui;
    private readonly SettingsService _settings;

    public VaultService(DispatcherQueue ui, SettingsService settings)
    {
        _ui = ui;
        _settings = settings;
    }

    private static CoreClient Core => App.Core;

    public ObservableCollection<VaultInfo> Vaults { get; } = [];

    [ObservableProperty]
    public partial VaultInfo? Current { get; private set; }

    /// <summary>The current vault changed, or its lock state changed.</summary>
    public event EventHandler? StateChanged;

    /// <summary>Items in a vault changed outside the current view (merge from disk, other page).</summary>
    public event EventHandler<string>? ContentChanged;

    public bool IsCurrentUnlocked => Current?.Unlocked == true;

    /// <summary>Opens (locked) every remembered vault that still exists; selects the last used.</summary>
    public async Task InitializeAsync()
    {
        foreach (var path in _settings.Current.RecentVaults.ToList())
        {
            if (!File.Exists(path))
                continue;
            try
            {
                Upsert(await Core.OpenLocalVaultAsync(path));
            }
            catch (CoreException)
            {
                // Unreadable or damaged: shown as missing on the welcome page instead.
            }
        }
        // Bitwarden accounts are remembered by the core itself.
        try
        {
            foreach (var info in await Core.ListVaultsAsync())
                Upsert(info);
        }
        catch (CoreException)
        {
            // The list is best effort at start-up.
        }
        var last = Vaults.FirstOrDefault(v => string.Equals(v.Path, _settings.Current.LastVaultPath, StringComparison.OrdinalIgnoreCase));
        SetCurrent(last ?? Vaults.FirstOrDefault());
    }

    public async Task<CreatedVault> CreateAsync(string path, string name, SecureInputBuffer password)
    {
        var created = await Core.CreateLocalVaultAsync(path, name, password);
        Upsert(created.Vault);
        _settings.RememberVault(created.Vault.Path);
        SetCurrent(created.Vault);
        return created;
    }

    /// <summary>A local vault created elsewhere (KeePass dialogs): remember and show it.</summary>
    public void AddLocal(VaultInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        Upsert(info);
        _settings.RememberVault(info.Path);
        SetCurrent(info, force: true);
    }

    /// <summary>A Bitwarden account finished logging in: show it.</summary>
    public void AddAccount(VaultInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        Upsert(info);
        SetCurrent(info, force: true);
    }

    /// <summary>Logs out of a Bitwarden account and forgets it on this device.</summary>
    public async Task LogoutAsync(string vaultId)
    {
        await Core.BitwardenLogoutAsync(vaultId);
        Remove(vaultId);
    }

    private void Remove(string vaultId)
    {
        var v = Vaults.FirstOrDefault(x => x.Id == vaultId);
        if (v is not null)
        {
            Vaults.Remove(v);
            // The account is forgotten on this device; logging in again lists it last.
            _settings.Update(s =>
            {
                s.VaultOrder.RemoveAll(p => SamePath(p, v.Path));
                s.VaultPreferWindowsHello?.Remove(v.Path.ToUpperInvariant());
            });
        }
        if (Current?.Id == vaultId)
            SetCurrent(Vaults.FirstOrDefault(), force: true);
    }

    /// <summary>A message for the user from a background event (remote logout, sync failure).</summary>
    public event EventHandler<string>? Notice;

    /// <summary>A vault's status (sync state, live updates) changed in the background.</summary>
    public event EventHandler<VaultInfo>? StatusUpdated;

    /// <summary>Another device asks to log in to this (unlocked) account.</summary>
    public event EventHandler<string>? LoginRequested;

    /// <summary>A program asks to use an SSH key (answer with AnswerSshRequestAsync).</summary>
    public event EventHandler<SshRequestEvent>? SshRequested;

    /// <summary>A browser extension asks to pair (answer with AnswerBrowserPairingAsync).</summary>
    public event EventHandler<BrowserPairingEvent>? BrowserPairingRequested;

    /// <summary>A browser asked for many different logins in a short time (answer with AnswerBrowserFillLimitAsync).</summary>
    public event EventHandler<BrowserFillLimitEvent>? BrowserFillLimitReached;

    /// <summary>A browser extension was paired, so the paired list in Settings is out of date.</summary>
    public event EventHandler? PairedBrowsersChanged;

    /// <summary>An SSH, pairing or fill-limit request (by request id) timed out unanswered.</summary>
    public event EventHandler<string>? PromptExpired;

    /// <summary>The browser extension asks to bring Passw0rd to the front.</summary>
    /// <summary>The browser extension asks for the window: to unlock, to show a login, or to start one.</summary>
    public event EventHandler<ShowWindowEvent>? ShowWindowRequested;

    /// <summary>Progress of a running vault health check.</summary>
    public event EventHandler<HealthProgressEvent>? HealthProgress;

    public async Task<VaultInfo> OpenAsync(string path)
    {
        var info = await Core.OpenLocalVaultAsync(path);
        Upsert(info);
        _settings.RememberVault(info.Path);
        SetCurrent(info);
        return info;
    }

    /// <summary>Runs an unlock call for the current vault and publishes the new state.</summary>
    public async Task UnlockCurrentAsync(Func<CoreClient, string, Task<VaultInfo>> unlock)
    {
        ArgumentNullException.ThrowIfNull(unlock);
        var current = Current ?? throw new InvalidOperationException("No vault selected.");
        var info = await unlock(Core, current.Id);
        Upsert(info);
        if (info.Kind is VaultKind.Local or VaultKind.Kdbx)
        {
            _settings.RememberVault(info.Path);
            if (_expiryNoticed.Add(info.Id))
                _expiryNoticeDue = info.Id;
        }
        SetCurrent(info, force: true);
    }

    /// <summary>Vaults whose expired items were pointed out this run (KeePassXC: the first unlock only).</summary>
    private readonly HashSet<string> _expiryNoticed = [];
    private string? _expiryNoticeDue;

    /// <summary>
    /// Whether the list should point out <paramref name="vaultId"/>'s expired items now: once, after
    /// the vault's first unlock since Passw0rd started.
    /// </summary>
    public bool TakeExpiryNotice(string vaultId)
    {
        if (_expiryNoticeDue != vaultId)
            return false;
        _expiryNoticeDue = null;
        return true;
    }

    private bool _justLocked;
    private bool _promptOnReturn;
    private int _pendingReturnLocks;

    /// <summary>
    /// Consumes whether the current vault just transitioned from unlocked to locked (and whether
    /// the lock happened while stepping away, so Windows Hello should prompt again on return).
    /// </summary>
    public (bool JustLocked, bool PromptOnReturn) TakeLockTransition()
    {
        var result = (_justLocked, _promptOnReturn);
        _justLocked = false;
        _promptOnReturn = false;
        return result;
    }

    public async Task LockAsync(string vaultId, bool promptOnReturn = false)
    {
        if (promptOnReturn)
            _pendingReturnLocks++;
        try
        {
            await Core.LockAsync(vaultId);
            await RefreshAsync();
        }
        finally
        {
            if (promptOnReturn)
                _pendingReturnLocks--;
        }
    }

    public async Task LockAllAsync(bool promptOnReturn = false)
    {
        if (Vaults.All(v => !v.Unlocked))
            return;
        if (promptOnReturn)
            _pendingReturnLocks++;
        try
        {
            await Core.LockAsync();
            await RefreshAsync();
        }
        finally
        {
            if (promptOnReturn)
                _pendingReturnLocks--;
        }
    }

    public async Task CloseAsync(string vaultId)
    {
        await Core.CloseVaultAsync(vaultId);
        var v = Vaults.FirstOrDefault(x => x.Id == vaultId);
        if (v is not null)
            Vaults.Remove(v);
        if (Current?.Id == vaultId)
            SetCurrent(Vaults.FirstOrDefault(), force: true);
    }

    public void Select(string vaultId) => SetCurrent(Vaults.FirstOrDefault(v => v.Id == vaultId));

    /// <summary>Lists the vaults in the user's order (Reorder vaults) and remembers it. Vaults
    /// missing from <paramref name="vaultIds"/> (added meanwhile) stay after the others.</summary>
    public void Reorder(IEnumerable<string> vaultIds)
    {
        ArgumentNullException.ThrowIfNull(vaultIds);
        var target = 0;
        foreach (var id in vaultIds)
        {
            var from = Vaults.ToList().FindIndex(v => v.Id == id);
            if (from < 0)
                continue;
            if (from != target)
                Vaults.Move(from, target);
            target++;
        }
        _settings.Update(s => s.VaultOrder = [.. Vaults.Select(v => v.Path).Where(p => p.Length > 0)]);
    }

    /// <summary>Replaces a vault's info after an operation that changed it.</summary>
    public void Publish(VaultInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        var wasUnlocked = Current?.Id == info.Id && Current.Unlocked;
        Upsert(info);
        if (Current?.Id == info.Id)
            SetCurrent(info, force: wasUnlocked != info.Unlocked);
    }

    /// <summary>
    /// Re-reads one vault's info after a failed operation changed its status (offline, with why),
    /// keeping the open page. A vault the core no longer lists (logged out) refreshes them all.
    /// </summary>
    public async Task ReloadAsync(string vaultId)
    {
        var list = await Core.ListVaultsAsync();
        if (list.FirstOrDefault(v => v.Id == vaultId) is { } info)
            Publish(info);
        else
            await RefreshAsync();
    }

    public async Task RefreshAsync()
    {
        var list = await Core.ListVaultsAsync();
        foreach (var info in list)
            Upsert(info);
        if (Current is not null)
            SetCurrent(list.FirstOrDefault(v => v.Id == Current.Id));
    }

    /// <summary>Core events arrive on a core thread.</summary>
    public void OnCoreEvent(Event evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        _ui.TryEnqueue(async () =>
        {
            switch (evt.EventCase)
            {
                case Event.EventOneofCase.VaultLocked:
                    await RefreshAsync();
                    break;
                case Event.EventOneofCase.VaultChanged:
                    ContentChanged?.Invoke(this, evt.VaultChanged.VaultId);
                    break;
                case Event.EventOneofCase.VaultStatus:
                    OnStatus(evt.VaultStatus);
                    break;
                case Event.EventOneofCase.LoginRequest:
                    LoginRequested?.Invoke(this, evt.LoginRequest.VaultId);
                    break;
                case Event.EventOneofCase.SshRequest:
                    SshRequested?.Invoke(this, evt.SshRequest);
                    break;
                case Event.EventOneofCase.BrowserPairing:
                    BrowserPairingRequested?.Invoke(this, evt.BrowserPairing);
                    break;
                case Event.EventOneofCase.BrowserFillLimit:
                    BrowserFillLimitReached?.Invoke(this, evt.BrowserFillLimit);
                    break;
                case Event.EventOneofCase.PairedBrowsersChanged:
                    PairedBrowsersChanged?.Invoke(this, EventArgs.Empty);
                    break;
                case Event.EventOneofCase.PromptExpired:
                    PromptExpired?.Invoke(this, evt.PromptExpired.RequestId);
                    break;
                case Event.EventOneofCase.ShowWindow:
                    ShowWindowRequested?.Invoke(this, evt.ShowWindow);
                    break;
                case Event.EventOneofCase.HealthProgress:
                    HealthProgress?.Invoke(this, evt.HealthProgress);
                    break;
            }
        });
    }

    private void OnStatus(VaultStatusEvent status)
    {
        if (status.Vault is null)
            return;
        if (status.LoggedOut)
        {
            // Not listed: this logout was already shown (or the account was never shown here).
            if (Vaults.FirstOrDefault(v => v.Id == status.Vault.Id) is not { } gone)
                return;
            Remove(gone.Id);
            Notice?.Invoke(this, $"You were logged out of {gone.Name}. {status.Message}".Trim());
            return;
        }
        if (!Vaults.Any(v => v.Id == status.Vault.Id))
            return;
        var wasUnlocked = Vaults.First(v => v.Id == status.Vault.Id).Unlocked;
        Upsert(status.Vault);
        if (Current?.Id == status.Vault.Id)
        {
            Current = status.Vault;
            if (wasUnlocked != status.Vault.Unlocked)
            {
                _justLocked = wasUnlocked && !status.Vault.Unlocked;
                _promptOnReturn = _justLocked && _pendingReturnLocks > 0;
                StateChanged?.Invoke(this, EventArgs.Empty);
            }
        }
        StatusUpdated?.Invoke(this, status.Vault);
    }

    public void NotifyContentChanged(string vaultId) => ContentChanged?.Invoke(this, vaultId);

    private void Upsert(VaultInfo info)
    {
        ApplyLockedName(info);
        var i = Vaults.ToList().FindIndex(v => v.Id == info.Id);
        if (i >= 0)
        {
            if (!Vaults[i].Equals(info))
                Vaults[i] = info;
            return;
        }
        // A vault new to the list goes where the user's order puts it; one never listed before
        // goes last and is remembered there, so the order doesn't change with which was used last.
        var rank = Rank(info.Path);
        var at = Vaults.ToList().FindIndex(v => Rank(v.Path) > rank);
        if (at < 0)
            Vaults.Add(info);
        else
            Vaults.Insert(at, info);
        if (rank == int.MaxValue && info.Path.Length > 0)
            _settings.Update(s => s.VaultOrder.Add(info.Path));
    }

    /// <summary>
    /// A locked vault file only has its file name: its own name is encrypted inside. The user can
    /// pick another for while it's locked (Vault settings › Name while locked): the vault's own name,
    /// kept up to date here at each unlock, or one they typed.
    /// </summary>
    private void ApplyLockedName(VaultInfo info)
    {
        if (info.Kind == VaultKind.Bitwarden || info.Path.Length == 0 || _settings.LockedNameFor(info.Path) is not { } chosen)
            return;
        if (!info.Unlocked)
        {
            if (chosen.Name.Length > 0)
                info.Name = chosen.Name;
        }
        else if (chosen.OwnName && chosen.Name != info.Name)
        {
            _settings.SetLockedName(info.Path, new LockedVaultName { OwnName = true, Name = info.Name });
        }
    }

    private int Rank(string path)
    {
        var i = _settings.Current.VaultOrder.FindIndex(p => SamePath(p, path));
        return i < 0 ? int.MaxValue : i;
    }

    private static bool SamePath(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private void SetCurrent(VaultInfo? info, bool force = false)
    {
        var wasSameUnlocked = Current is { Unlocked: true } && info is { Unlocked: false } && Current.Id == info.Id;
        var changed = force || Current?.Id != info?.Id || Current?.Unlocked != info?.Unlocked;
        if (changed)
        {
            _justLocked = wasSameUnlocked;
            _promptOnReturn = wasSameUnlocked && _pendingReturnLocks > 0;
        }
        Current = info;
        OnPropertyChanged(nameof(IsCurrentUnlocked));
        if (info is not null)
            _settings.Update(s => s.LastVaultPath = info.Path);
        if (changed)
            StateChanged?.Invoke(this, EventArgs.Empty);
    }
}
