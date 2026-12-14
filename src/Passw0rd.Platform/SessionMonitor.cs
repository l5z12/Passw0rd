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
    private const nuint SubclassId = 0x5057_3044; // "PW0D"
    private readonly HWND _hwnd;
    private GCHandle _self;

    public SessionMonitor(nint hwnd)
    {
        _hwnd = new HWND(hwnd);
        _self = GCHandle.Alloc(this);
        if (!PInvoke.SetWindowSubclass(_hwnd, &SubclassProc, SubclassId, (nuint)GCHandle.ToIntPtr(_self)))
        {
            _self.Free();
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
            if (GCHandle.FromIntPtr((nint)refData).Target is SessionMonitor monitor)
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

    public void Dispose()
    {
        if (!_self.IsAllocated)
            return;
        _ = PInvoke.WTSUnRegisterSessionNotification(_hwnd);
        _ = PInvoke.RemoveWindowSubclass(_hwnd, &SubclassProc, SubclassId);
        _self.Free();
    }
}
