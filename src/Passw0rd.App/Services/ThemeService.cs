using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;

namespace Passw0rd.App.Services;

/// <summary>The app theme (Settings › Theme) for every Passw0rd window, title bar included.</summary>
internal static class ThemeService
{
    private static ElementTheme Element(string? theme) => theme switch
    {
        "Light" => ElementTheme.Light,
        "Dark" => ElementTheme.Dark,
        _ => ElementTheme.Default,
    };

    /// <summary>
    /// Title bars (and the caption buttons of windows that draw their own) follow Windows' app
    /// mode unless told otherwise, so a dark Passw0rd on a light Windows got light caption buttons.
    /// </summary>
    private static TitleBarTheme TitleBar(string? theme) => theme switch
    {
        "Light" => TitleBarTheme.Light,
        "Dark" => TitleBarTheme.Dark,
        _ => TitleBarTheme.UseDefaultAppMode,
    };

    /// <summary>Applies a newly chosen theme to the main window.</summary>
    public static void Apply(string theme)
    {
        if (App.Window is { } window)
            ApplyTo(window, theme);
    }

    /// <summary>Gives a window the current theme; call after setting its Content.</summary>
    public static void ApplyTo(Window window) => ApplyTo(window, App.Settings.Current.Theme);

    private static void ApplyTo(Window window, string? theme)
    {
        if (window.Content is FrameworkElement root)
            root.RequestedTheme = Element(theme);
        window.AppWindow.TitleBar.PreferredTheme = TitleBar(theme);
    }
}
