// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using System.Diagnostics;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Conditions;
using FlaUI.Core.Definitions;
using FlaUI.Core.Tools;
using FlaUI.UIA3;

namespace Passw0rd.UITests;

/// <summary>
/// Launches the app against a throwaway data folder and drives it through UI Automation.
/// Rules: screenshots use PrintWindow (only this window, never the user's screen) and nothing
/// moves the real mouse (Invoke / SelectionItem / Value patterns only).
/// </summary>
public abstract class AppSession : IDisposable
{
    protected string Root { get; } = Directory.CreateTempSubdirectory("pw0-ui-").FullName;
    private readonly string? _shots = Environment.GetEnvironmentVariable("PASSW0RD_UITEST_SHOTS");
    private UIA3Automation? _automation;
    protected Application? App { get; private set; }
    protected Window? MainWindow { get; private set; }

    protected ConditionFactory Cf => _automation!.ConditionFactory;

    protected static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Passw0rd.slnx")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }

    protected static string AppExe() =>
        Environment.GetEnvironmentVariable("PASSW0RD_APP_EXE")
        ?? Path.Combine(RepoRoot(), "src", "Passw0rd.App", "bin", "unpackaged", "x64", "Debug", "net10.0-windows10.0.26100.0", "win-x64", "Passw0rd.exe");

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetProcessDpiAwarenessContext(nint value);

    /// <summary>Starts the app with <paramref name="dataDir"/> as its data folder.</summary>
    protected Window Launch(string dataDir, IReadOnlyDictionary<string, string>? environment = null)
    {
        // Physical-pixel coordinates so screenshots cover the whole window on scaled displays.
        SetProcessDpiAwarenessContext(-4);
        var start = new ProcessStartInfo(AppExe()) { UseShellExecute = false };
        start.Environment["PASSW0RD_DATA_DIR"] = dataDir;
        start.Environment["PASSW0RD_ALLOW_CAPTURE"] = "1";
        // Do not take keyboard focus from whoever is using the machine (see App.ShowMainWindow).
        start.Environment["PASSW0RD_UITEST_NOACTIVATE"] = "1";
        // Approvals skip the real Windows Hello prompt (Debug builds only).
        start.Environment["PASSW0RD_UITEST_NO_HELLO"] = "1";
        foreach (var (name, value) in environment ?? new Dictionary<string, string>())
            start.Environment[name] = value;
        App = Application.Launch(start);
        _automation = new UIA3Automation();
        MainWindow = App.GetMainWindow(_automation, TimeSpan.FromSeconds(30));
        return MainWindow;
    }

    protected void Shot(string name)
    {
        if (_shots is null || MainWindow is null)
            return;
        Directory.CreateDirectory(_shots);
        // Let the page entrance transition finish; mid-slide shots look off-centre.
        Thread.Sleep(900);
        var hwnd = MainWindow.Properties.NativeWindowHandle.Value;
        GetWindowRect(hwnd, out var r);
        using var bmp = new System.Drawing.Bitmap(r.Right - r.Left, r.Bottom - r.Top);
        using (var g = System.Drawing.Graphics.FromImage(bmp))
        {
            var hdc = g.GetHdc();
            PrintWindow(hwnd, hdc, 2 /* PW_RENDERFULLCONTENT */);
            g.ReleaseHdc(hdc);
        }
        bmp.Save(Path.Combine(_shots, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);
    }

    private struct Rect
    {
        public int Left, Top, Right, Bottom;
    }

    /// <summary>Restores a minimized window without activating it or taking keyboard focus.</summary>
    protected void RestoreWithoutActivating()
    {
        if (MainWindow is null)
            return;
        ShowWindow(MainWindow.Properties.NativeWindowHandle.Value, 4 /* SW_SHOWNOACTIVATE */);
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool GetWindowRect(nint hwnd, out Rect rect);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool PrintWindow(nint hwnd, nint hdc, uint flags);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool ShowWindow(nint hwnd, int nCmdShow);

    protected T Wait<T>(Func<T?> find, string what, int seconds = 20) where T : class
    {
        var found = Retry.WhileNull(find, TimeSpan.FromSeconds(seconds), TimeSpan.FromMilliseconds(200)).Result;
        if (found is not null)
            return found;
        // Diagnostics: what the window shows instead.
        var texts = "";
        if (MainWindow is not null)
        {
            Shot("fail");
            texts = string.Join(" | ", MainWindow.FindAllDescendants(Cf.ByControlType(ControlType.Text))
                .Select(t => { try { return t.Name; } catch (Exception) { return null; } }).Where(n => !string.IsNullOrWhiteSpace(n)).Take(60));
        }
        throw new TimeoutException($"Timed out waiting for {what}. Visible text: {texts}");
    }

    protected AutomationElement Find(string automationId, string what, int seconds = 20) =>
        Wait(() => MainWindow!.FindFirstDescendant(Cf.ByAutomationId(automationId)), what, seconds);

    protected AutomationElement FindName(string name, ControlType type, string what, int seconds = 20) =>
        Wait(() => MainWindow!.FindFirstDescendant(Cf.ByName(name).And(Cf.ByControlType(type))), what, seconds);

    /// <summary>Opens a button's menu and returns the named item. Menus close in a window that is
    /// not active, so when the item does not show up the window is activated (briefly taking the
    /// keyboard) and the button invoked again.</summary>
    protected AutomationElement OpenMenu(AutomationElement button, string item)
    {
        ArgumentNullException.ThrowIfNull(button);
        AutomationElement? Find() => MainWindow!.FindFirstDescendant(Cf.ByName(item).And(Cf.ByControlType(ControlType.MenuItem)));
        button.AsButton().Invoke();
        var found = Retry.WhileNull(Find, TimeSpan.FromSeconds(3), TimeSpan.FromMilliseconds(200)).Result;
        if (found is not null)
            return found;
        MainWindow!.Focus();
        button.AsButton().Invoke();
        return Wait(Find, $"the \"{item}\" menu item");
    }

    protected static void Select(AutomationElement item)
    {
        if (item.Patterns.Invoke.IsSupported)
            item.Patterns.Invoke.Pattern.Invoke();
        else
            item.Patterns.SelectionItem.Pattern.Select();
    }

    /// <summary>Runs a scenario; a crash of the app is reported as such.</summary>
    protected void Run(Action scenario)
    {
        ArgumentNullException.ThrowIfNull(scenario);
        try
        {
            scenario();
        }
        catch (Exception ex) when (App is { HasExited: true })
        {
            string code;
            try
            {
                code = $"0x{App.ExitCode:X8}";
            }
            catch (InvalidOperationException)
            {
                code = "unknown"; // Not readable for every launch.
            }
            throw new InvalidOperationException($"The app exited (code {code}) during the scenario.", ex);
        }
    }

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (!disposing)
            return;
        if (App is not null)
        {
            // Closing the window ends the app (and zeroizes the core). Kill only as a fallback.
            try { App.Close(); } catch (Exception) { }
            for (var i = 0; i < 50 && !App.HasExited; i++)
                Thread.Sleep(100);
            if (!App.HasExited)
                App.Kill();
            App.Dispose();
        }
        _automation?.Dispose();
        try { Directory.Delete(Root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
