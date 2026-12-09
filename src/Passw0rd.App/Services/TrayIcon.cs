using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Passw0rd.App.Services;

/// <summary>
/// The notification-area icon (Shell_NotifyIcon). Its messages arrive through a subclass of the
/// main window; the callback is a static <c>UnmanagedCallersOnly</c> function, so no delegate
/// thunk is needed (Arbitrary Code Guard).
/// </summary>
internal sealed unsafe partial class TrayIcon : IDisposable
{
    private const uint WmApp = 0x8000;
    private const uint CallbackMessage = WmApp + 0x37;
    private const nuint SubclassId = 0x50573072; // "PW0r"

    private const uint NimAdd = 0, NimDelete = 2, NimSetVersion = 4;
    private const uint NifMessage = 1, NifIcon = 2, NifTip = 4, NifShowTip = 0x80;
    private const uint NotifyIconVersion4 = 4;
    private const uint WmContextMenu = 0x007B, WmLButtonUp = 0x0202, WmRButtonUp = 0x0205, NinSelect = 0x0400, NinKeySelect = 0x0401;

    private const uint MenuOpen = 1, MenuLock = 2, MenuExit = 3;

    private static TrayIcon? s_current;

    private readonly nint _hwnd;
    private readonly nint _icon;
    private readonly uint _taskbarCreated;
    private bool _shown;

    public event EventHandler? OpenRequested;
    public event EventHandler? LockRequested;
    public event EventHandler? ExitRequested;

    public TrayIcon(nint hwnd, string iconPath)
    {
        _hwnd = hwnd;
        _icon = LoadImageW(0, iconPath, 1 /* IMAGE_ICON */, 0, 0, 0x10 /* LR_LOADFROMFILE */ | 0x40 /* LR_DEFAULTSIZE */);
        _taskbarCreated = RegisterWindowMessageW("TaskbarCreated");
        s_current = this;
        SetWindowSubclass(hwnd, &SubclassProc, SubclassId, 0);
    }

    public bool IsShown => _shown;

    [StructLayout(LayoutKind.Sequential)]
    private struct NotifyIconData
    {
        public uint cbSize;
        public nint hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public nint hIcon;
        public fixed char szTip[128];
        public uint dwState;
        public uint dwStateMask;
        public fixed char szInfo[256];
        public uint uVersion;
        public fixed char szInfoTitle[64];
        public uint dwInfoFlags;
        public Guid guidItem;
        public nint hBalloonIcon;
    }

    private NotifyIconData Data()
    {
        var d = new NotifyIconData
        {
            cbSize = (uint)sizeof(NotifyIconData),
            hWnd = _hwnd,
            uID = 1,
            uFlags = NifMessage | NifIcon | NifTip | NifShowTip,
            uCallbackMessage = CallbackMessage,
            hIcon = _icon,
            uVersion = NotifyIconVersion4,
        };
        const string tip = "Passw0rd";
        for (var i = 0; i < tip.Length; i++)
            d.szTip[i] = tip[i];
        return d;
    }

    public void Show()
    {
        if (_shown)
            return;
        var d = Data();
        if (Shell_NotifyIconW(NimAdd, &d))
        {
            Shell_NotifyIconW(NimSetVersion, &d);
            _shown = true;
        }
    }

    public void Hide()
    {
        if (!_shown)
            return;
        var d = Data();
        Shell_NotifyIconW(NimDelete, &d);
        _shown = false;
    }

    public void Dispose()
    {
        Hide();
        RemoveWindowSubclass(_hwnd, &SubclassProc, SubclassId);
        if (_icon != 0)
            DestroyIcon(_icon);
        if (s_current == this)
            s_current = null;
    }

    private void ShowMenu()
    {
        var menu = CreatePopupMenu();
        AppendMenuW(menu, 0, MenuOpen, "Open Passw0rd");
        AppendMenuW(menu, 0, MenuLock, "Lock all vaults");
        AppendMenuW(menu, 0x800 /* MF_SEPARATOR */, 0, null);
        AppendMenuW(menu, 0, MenuExit, "Exit");
        GetCursorPos(out var p);
        // The menu closes when it loses focus only if the owner is in the foreground.
        SetForegroundWindow(_hwnd);
        var cmd = TrackPopupMenu(menu, 0x0100 /* TPM_RETURNCMD */ | 0x0002 /* TPM_RIGHTBUTTON */, p.X, p.Y, 0, _hwnd, 0);
        DestroyMenu(menu);
        switch ((uint)cmd)
        {
            case MenuOpen: OpenRequested?.Invoke(this, EventArgs.Empty); break;
            case MenuLock: LockRequested?.Invoke(this, EventArgs.Empty); break;
            case MenuExit: ExitRequested?.Invoke(this, EventArgs.Empty); break;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint SubclassProc(nint hwnd, uint msg, nint wParam, nint lParam, nuint id, nuint data)
    {
        var tray = s_current;
        if (tray is not null)
        {
            if (msg == CallbackMessage)
            {
                var ev = (uint)(lParam & 0xFFFF);
                switch (ev)
                {
                    case WmLButtonUp or NinSelect or NinKeySelect:
                        tray.OpenRequested?.Invoke(tray, EventArgs.Empty);
                        return 0;
                    case WmContextMenu or WmRButtonUp:
                        tray.ShowMenu();
                        return 0;
                }
            }
            else if (msg == tray._taskbarCreated && tray._shown)
            {
                // Explorer restarted: the icon is gone and must be added again.
                tray._shown = false;
                tray.Show();
            }
        }
        return DefSubclassProc(hwnd, msg, wParam, lParam);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;
    }

    [LibraryImport("shell32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Shell_NotifyIconW(uint message, NotifyIconData* data);

    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowSubclass(nint hwnd, delegate* unmanaged[Stdcall]<nint, uint, nint, nint, nuint, nuint, nint> proc, nuint id, nuint data);

    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RemoveWindowSubclass(nint hwnd, delegate* unmanaged[Stdcall]<nint, uint, nint, nint, nuint, nuint, nint> proc, nuint id);

    [LibraryImport("comctl32.dll")]
    private static partial nint DefSubclassProc(nint hwnd, uint msg, nint wParam, nint lParam);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint LoadImageW(nint instance, string name, uint type, int cx, int cy, uint load);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(nint icon);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterWindowMessageW(string name);

    [LibraryImport("user32.dll")]
    private static partial nint CreatePopupMenu();

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AppendMenuW(nint menu, uint flags, nuint id, string? text);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyMenu(nint menu);

    [LibraryImport("user32.dll")]
    private static partial int TrackPopupMenu(nint menu, uint flags, int x, int y, int reserved, nint hwnd, nint rect);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCursorPos(out Point point);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hwnd);
}
