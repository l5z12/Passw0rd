using System.Runtime.InteropServices;

namespace Passw0rd.UITests;

/// <summary>Minimal Unicode-text clipboard access (to verify copies and restore the user's text).</summary>
internal static unsafe partial class TextClipboard
{
    private const uint CfUnicodeText = 13;
    private const uint GmemMoveable = 2;

    public static string? Read()
    {
        if (!Open())
            return null;
        try
        {
            var h = GetClipboardData(CfUnicodeText);
            if (h == 0)
                return null;
            var p = GlobalLock(h);
            try
            {
                return p == 0 ? null : new string((char*)p);
            }
            finally
            {
                GlobalUnlock(h);
            }
        }
        finally
        {
            CloseClipboard();
        }
    }

    public static void Write(string? text)
    {
        if (!Open())
            return;
        try
        {
            EmptyClipboard();
            if (text is null)
                return;
            var bytes = (nuint)((text.Length + 1) * 2);
            var h = GlobalAlloc(GmemMoveable, bytes);
            var p = (char*)GlobalLock(h);
            fixed (char* src = text)
                Buffer.MemoryCopy(src, p, (long)bytes, text.Length * 2);
            p[text.Length] = '\0';
            GlobalUnlock(h);
            SetClipboardData(CfUnicodeText, h);
        }
        finally
        {
            CloseClipboard();
        }
    }

    private static bool Open()
    {
        for (var i = 0; i < 20; i++)
        {
            if (OpenClipboard(0))
                return true;
            Thread.Sleep(25);
        }
        return false;
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint owner);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll")]
    private static partial nint GetClipboardData(uint format);

    [LibraryImport("user32.dll")]
    private static partial nint SetClipboardData(uint format, nint mem);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalAlloc(uint flags, nuint bytes);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalLock(nint mem);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint mem);
}
