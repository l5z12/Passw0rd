using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Graphics;

namespace Passw0rd.App.Views;

/// <summary>
/// Sizes the small prompt windows (pair browser, SSH key, fill limit) to their content: a fixed
/// width and exactly as tall as the panel, so nothing is cut off and no gap is left under the
/// buttons, however long the browser, server or key names are. It follows later changes too, such
/// as an error replacing the status line.
/// </summary>
internal static partial class PromptWindowLayout
{
    public static void SetContent(Window window, FrameworkElement panel, double width)
    {
        // The scroll viewer measures the panel at unlimited height, so its size is what the content
        // needs rather than what the window has. No scroll bar shows, as the window then fits it.
        panel.VerticalAlignment = VerticalAlignment.Top;
        window.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        // A first fit before the window shows, so it doesn't appear at the wrong height; the
        // layout pass then corrects it if this measure (outside the live tree) came out different.
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
        panel.Measure(new Windows.Foundation.Size(width, double.PositiveInfinity));
        Fit(window, GetDpiForWindow(hwnd) / 96.0, width, panel.DesiredSize.Height);
        panel.SizeChanged += (_, e) =>
            Fit(window, panel.XamlRoot?.RasterizationScale ?? GetDpiForWindow(hwnd) / 96.0, width, e.NewSize.Height);
    }

    private static void Fit(Window window, double scale, double width, double height)
    {
        if (height <= 0)
            return;
        var size = new SizeInt32((int)Math.Ceiling(width * scale), (int)Math.Ceiling(height * scale));
        var current = window.AppWindow.ClientSize;
        if (size.Width != current.Width || size.Height != current.Height)
            window.AppWindow.ResizeClient(size);
    }

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint hwnd);
}
