using Passw0rd.Platform;

namespace Passw0rd.App.Services;

/// <summary>Applies screen-capture exclusion to app windows.</summary>
internal static class CaptureProtection
{
    /// <summary>
    /// Excludes <paramref name="window"/> from capture when <paramref name="enabled"/>. Debug builds
    /// can force it off with <c>PASSW0RD_ALLOW_CAPTURE=1</c> so UI work can be screenshotted; release
    /// builds ignore the variable. Returns whether the window is now excluded.
    /// </summary>
    public static bool Apply(Microsoft.UI.Xaml.Window window, bool enabled)
    {
#if DEBUG
        if (Environment.GetEnvironmentVariable("PASSW0RD_ALLOW_CAPTURE") == "1")
            enabled = false;
#endif
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
        return WindowHardening.SetCaptureExcluded(hwnd, enabled) && enabled;
    }
}
