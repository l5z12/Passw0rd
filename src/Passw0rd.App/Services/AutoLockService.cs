using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Passw0rd.Platform;

namespace Passw0rd.App.Services;

/// <summary>
/// Locks every vault on: system-wide inactivity, Windows lock, sleep/hibernate, and (optionally)
/// minimizing the window. Triggers that fire while nothing is unlocked are no-ops.
/// </summary>
public sealed class AutoLockService : IDisposable
{
    private readonly SettingsService _settings;
    private readonly VaultService _vaults;
    private readonly DispatcherQueue _ui;
    private readonly DispatcherQueueTimer _idleTimer;
    private readonly SessionMonitor _session;
    private readonly AppWindow _window;

    public AutoLockService(SettingsService settings, VaultService vaults, DispatcherQueue ui, nint hwnd, AppWindow window)
    {
        _settings = settings;
        _vaults = vaults;
        _ui = ui;
        _window = window;

        // Only physical input counts as activity (unless the user chose otherwise).
        IdleMonitor.Start();
        _idleTimer = ui.CreateTimer();
        _idleTimer.Interval = TimeSpan.FromSeconds(5);
        _idleTimer.Tick += (_, _) => CheckIdle();
        _idleTimer.Start();

        _session = new SessionMonitor(hwnd);
        _session.SessionLocked += (_, _) => { if (_settings.Current.LockOnSystemLock) LockSoon(promptOnReturn: true); };
        _session.SessionUnlocked += (_, _) => _ui.TryEnqueue(() => Returned?.Invoke(this, EventArgs.Empty));
        _session.Suspending += (_, _) => { if (_settings.Current.LockOnSleep) LockSoon(promptOnReturn: true); };
        _session.Resumed += (_, _) => _ui.TryEnqueue(() => Returned?.Invoke(this, EventArgs.Empty));
        _window.Changed += OnWindowChanged;
    }

    /// <summary>The user returned from Windows lock or sleep/hibernate (raised on the UI thread).</summary>
    public event EventHandler? Returned;

    private bool _policyBusy;

    private void CheckIdle()
    {
        var idle = IdleMonitor.IdleTime(_settings.Current.IdleCountsSimulatedInput);
        var minutes = _settings.Current.AutoLockMinutes;
        if (minutes > 0 && idle >= TimeSpan.FromMinutes(minutes))
        {
            LockSoon();
            return;
        }
        // An organization's maximum vault timeout caps the setting for that account, and may log
        // the account out instead of locking it.
        if (_policyBusy)
            return;
        var due = _vaults.Vaults
            .Where(v => v.Unlocked && v.Policy is { MaxVaultTimeoutMinutes: > 0 } p && idle >= TimeSpan.FromMinutes(p.MaxVaultTimeoutMinutes))
            .Select(v => (v.Id, LogOut: v.Policy.VaultTimeoutLogsOut))
            .ToList();
        if (due.Count == 0)
            return;
        _policyBusy = true;
        _ui.TryEnqueue(async () =>
        {
            try
            {
                foreach (var (id, logOut) in due)
                {
                    if (logOut)
                        await _vaults.LogoutAsync(id);
                    else
                        await _vaults.LockAsync(id);
                }
            }
            catch (Passw0rd.Core.CoreException)
            {
                // Already locked or gone.
            }
            finally
            {
                _policyBusy = false;
            }
        });
    }

    /// <summary>The strictest maximum vault timeout of the unlocked accounts (minutes; 0 = none).</summary>
    public static int PolicyLimitMinutes(VaultService vaults)
    {
        ArgumentNullException.ThrowIfNull(vaults);
        return vaults.Vaults
            .Where(v => v.Policy is { MaxVaultTimeoutMinutes: > 0 })
            .Select(v => (int)v.Policy.MaxVaultTimeoutMinutes)
            .DefaultIfEmpty(0)
            .Min();
    }

    private void OnWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (args.DidPresenterChange || args.DidSizeChange)
        {
            if (_settings.Current.LockOnMinimize && sender.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized })
                LockSoon(promptOnReturn: true);
        }
    }

    private void LockSoon(bool promptOnReturn = false) => _ui.TryEnqueue(async () => await _vaults.LockAllAsync(promptOnReturn));

    public void Dispose()
    {
        _idleTimer.Stop();
        _window.Changed -= OnWindowChanged;
        _session.Dispose();
    }
}
