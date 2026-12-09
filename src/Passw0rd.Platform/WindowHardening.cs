using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.UI.WindowsAndMessaging;

namespace Passw0rd.Platform;

/// <summary>Per-window protections applied to every Passw0rd window.</summary>
public static class WindowHardening
{
    /// <summary>
    /// Excludes the window from screen capture, screenshots, recording and remote-desktop capture
    /// APIs (it renders as black / is omitted). Returns <c>false</c> if the OS refused.
    /// </summary>
    public static bool SetCaptureExcluded(nint hwnd, bool excluded)
    {
        var affinity = excluded
            ? WINDOW_DISPLAY_AFFINITY.WDA_EXCLUDEFROMCAPTURE
            : WINDOW_DISPLAY_AFFINITY.WDA_NONE;
        return PInvoke.SetWindowDisplayAffinity(new HWND(hwnd), affinity);
    }

    /// <summary>Whether the window is currently excluded from capture.</summary>
    public static unsafe bool IsCaptureExcluded(nint hwnd)
    {
        uint affinity = 0;
        return PInvoke.GetWindowDisplayAffinity(new HWND(hwnd), &affinity)
            && affinity == (uint)WINDOW_DISPLAY_AFFINITY.WDA_EXCLUDEFROMCAPTURE;
    }
}
