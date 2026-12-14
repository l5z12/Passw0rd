using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;

namespace Passw0rd.Platform;

/// <summary>
/// Raises <see cref="SessionLocked"/> when Windows locks (Win+L, lid close, screen saver lock) and
/// <see cref="Suspending"/> before sleep/hibernate, by subclassing the main window.
/// </summary>
public sealed unsafe partial class SessionMonitor : IDisposable
{
    private const uint WmNcDestroy = 0x0082;
    private static long s_nextToken;
    private static readonly ConcurrentDictionary<nint, SessionMonitor> s_monitors = new();

    private readonly HWND _hwnd;
    private readonly nint _token;
    private int _disposed;

    private static nint NextToken()
    {
        nint token;
        do
        {
            token = (nint)Interlocked.Increment(ref s_nextToken);
        }
        while (token == 0);
        return token;
    }

    public SessionMonitor(nint hwnd)
    {
        _hwnd = new HWND(hwnd);
        _token = NextToken();
        s_monitors[_token] = this;
        if (!PInvoke.SetWindowSubclass(_hwnd, &SubclassProc, (nuint)_token, (nuint)_token))
        {
            s_monitors.TryRemove(_token, out _);
            throw new InvalidOperationException("Could not monitor session events.");
        }
        _ = PInvoke.WTSRegisterSessionNotification(_hwnd, PInvoke.NOTIFY_FOR_THIS_SESSION);
    }

    public event EventHandler? SessionLocked;

    public event EventHandler? SessionUnlocked;

    public event EventHandler? Suspending;

    public event EventHandler? Resumed;

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static LRESULT SubclassProc(HWND hwnd, uint msg, WPARAM wParam, LPARAM lParam, nuint id, nuint refData)
    {
        try
        {
            if (msg == WmNcDestroy)
            {
                _ = PInvoke.WTSUnRegisterSessionNotification(hwnd);
                _ = PInvoke.RemoveWindowSubclass(hwnd, &SubclassProc, id);
                if (s_monitors.TryRemove((nint)refData, out var destroyed))
                    Interlocked.Exchange(ref destroyed._disposed, 1);
            }
            else if (s_monitors.TryGetValue((nint)refData, out var monitor))
            {
                if (msg == PInvoke.WM_WTSSESSION_CHANGE)
                {
                    if (wParam.Value == PInvoke.WTS_SESSION_LOCK)
                        monitor.SessionLocked?.Invoke(monitor, EventArgs.Empty);
                    else if (wParam.Value == PInvoke.WTS_SESSION_UNLOCK)
                        monitor.SessionUnlocked?.Invoke(monitor, EventArgs.Empty);
                }
                else if (msg == PInvoke.WM_POWERBROADCAST)
                {
                    if (wParam.Value == PInvoke.PBT_APMSUSPEND)
                        monitor.Suspending?.Invoke(monitor, EventArgs.Empty);
                    else if (wParam.Value == PInvoke.PBT_APMRESUMESUSPEND)
                        monitor.Resumed?.Invoke(monitor, EventArgs.Empty);
                }
            }
        }
#pragma warning disable CA1031 // A window procedure must never throw into native code.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
        return PInvoke.DefSubclassProc(hwnd, msg, wParam, lParam);
    }

    /// <summary>
    /// Removes the window subclass and session notification registration. Must be called on the
    /// window's owning UI thread (Comctl32 subclass APIs are not thread-safe).
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        s_monitors.TryRemove(_token, out _);
        _ = PInvoke.WTSUnRegisterSessionNotification(_hwnd);
        _ = PInvoke.RemoveWindowSubclass(_hwnd, &SubclassProc, (nuint)_token);
    }
}
