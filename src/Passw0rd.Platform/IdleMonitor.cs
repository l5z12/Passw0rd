using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.UI.Input.KeyboardAndMouse;

namespace Passw0rd.Platform;

/// <summary>
/// User idle time for auto-lock. After <see cref="Start"/>, only physical keyboard and mouse input
/// counts: low-level input hooks are told which input was simulated (SendInput), which another
/// program running as the user could send to keep the vaults from locking. Windows' own
/// last-input time counts simulated input too; it is the fallback when the hooks can't be set.
/// </summary>
public static unsafe partial class IdleMonitor
{
    private const int WhKeyboardLl = 13;
    private const int WhMouseLl = 14;
    private const uint LlkhfInjected = 0x10;
    private const uint LlmhfInjected = 0x01;

    /// <summary>GetTickCount64 of the last physical input.</summary>
    private static long s_lastPhysical;
    private static int s_started;
    private static volatile bool s_hooked;

    /// <summary>Whether simulated input is being ignored (the hooks are in place).</summary>
    public static bool IgnoresSimulatedInput => s_hooked;

    /// <summary>Starts watching physical input on a thread of its own (once).</summary>
    public static void Start()
    {
        if (Interlocked.Exchange(ref s_started, 1) != 0)
            return;
        Volatile.Write(ref s_lastPhysical, (long)PInvoke.GetTickCount64());
        using var ready = new ManualResetEventSlim();
        var thread = new Thread(() => Watch(ready)) { IsBackground = true, Name = "Passw0rd input watch" };
        thread.Start();
        ready.Wait(TimeSpan.FromSeconds(2));
    }

    /// <summary>
    /// Time since the last input. Simulated input counts only when <paramref name="countSimulated"/>
    /// (for on-screen keyboards, voice control and remote-control tools) or when the hooks are
    /// missing.
    /// </summary>
    public static TimeSpan IdleTime(bool countSimulated)
    {
        var now = (long)PInvoke.GetTickCount64();
        if (!countSimulated && s_hooked)
            return TimeSpan.FromMilliseconds(Math.Max(0, now - Volatile.Read(ref s_lastPhysical)));
        var info = new LASTINPUTINFO { cbSize = (uint)sizeof(LASTINPUTINFO) };
        if (!PInvoke.GetLastInputInfo(&info))
            return TimeSpan.Zero;
        // dwTime is the low 32 bits of the tick count; compare in the same 32-bit space.
        return TimeSpan.FromMilliseconds(unchecked((uint)now - info.dwTime));
    }

    private static void Watch(ManualResetEventSlim ready)
    {
        var module = GetModuleHandleW(null);
        var keyboard = SetWindowsHookExW(WhKeyboardLl, &KeyboardHook, module, 0);
        var mouse = SetWindowsHookExW(WhMouseLl, &MouseHook, module, 0);
        s_hooked = keyboard != 0 && mouse != 0;
        ready.Set();
        if (s_hooked)
        {
            // Low-level hooks are called on this thread while it waits for messages.
            Msg msg;
            while (GetMessageW(&msg, 0, 0, 0) > 0)
            {
            }
        }
        // Windows may also drop the hooks if they ever stall; then the last physical input stops
        // moving and the vaults lock early, which is the safe side.
        s_hooked = false;
        if (keyboard != 0)
            UnhookWindowsHookEx(keyboard);
        if (mouse != 0)
            UnhookWindowsHookEx(mouse);
    }

    [UnmanagedCallersOnly]
    private static nint KeyboardHook(int code, nint wParam, nint lParam)
    {
        if (code >= 0 && (((KeyboardHookData*)lParam)->Flags & LlkhfInjected) == 0)
            Volatile.Write(ref s_lastPhysical, (long)PInvoke.GetTickCount64());
        return CallNextHookEx(0, code, wParam, lParam);
    }

    [UnmanagedCallersOnly]
    private static nint MouseHook(int code, nint wParam, nint lParam)
    {
        if (code >= 0 && (((MouseHookData*)lParam)->Flags & LlmhfInjected) == 0)
            Volatile.Write(ref s_lastPhysical, (long)PInvoke.GetTickCount64());
        return CallNextHookEx(0, code, wParam, lParam);
    }

    /// <summary>KBDLLHOOKSTRUCT.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct KeyboardHookData
    {
        public uint VkCode;
        public uint ScanCode;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    /// <summary>MSLLHOOKSTRUCT.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct MouseHookData
    {
        public int X;
        public int Y;
        public uint MouseData;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    /// <summary>MSG.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Msg
    {
        public nint Hwnd;
        public uint Message;
        public nuint WParam;
        public nint LParam;
        public uint Time;
        public int X;
        public int Y;
        public uint Private;
    }

    [LibraryImport("user32.dll", EntryPoint = "SetWindowsHookExW")]
    private static partial nint SetWindowsHookExW(int idHook, delegate* unmanaged<int, nint, nint, nint> lpfn, nint hmod, uint dwThreadId);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnhookWindowsHookEx(nint hhk);

    [LibraryImport("user32.dll")]
    private static partial nint CallNextHookEx(nint hhk, int nCode, nint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    private static partial int GetMessageW(Msg* lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint GetModuleHandleW(string? lpModuleName);
}
