using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Animation;
using Passw0rd.App.Services;
using Passw0rd.App.Views;
using Windows.Graphics;

namespace Passw0rd.App;

public sealed partial class MainWindow : Window
{
    /// <summary>The window's bounds the last time it was neither minimized nor maximized.</summary>
    private RectInt32 _restored;
    private bool _maximized;

    public MainWindow()
    {
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        // WinUI's tall caption buttons, matching the 48px TitleBar control (the default is 32px buttons).
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        AppWindow.SetIcon("Assets/AppIcon.ico");
        // AppWindow sizes are physical pixels; scale design sizes by the window's DPI.
        var scale = GetDpiForWindow(Hwnd) / 96.0;
        if (AppWindow.Presenter is OverlappedPresenter presenter)
        {
            // Narrower than this, the item list and the item pane no longer fit side by side.
            presenter.PreferredMinimumWidth = (int)(720 * scale);
            presenter.PreferredMinimumHeight = (int)(480 * scale);
        }
        if (!RestorePlacement())
            AppWindow.Resize(new SizeInt32((int)(1200 * scale), (int)(780 * scale)));
        _restored = new RectInt32(AppWindow.Position.X, AppWindow.Position.Y, AppWindow.Size.Width, AppWindow.Size.Height);
        Activated += (_, args) => IsActive = args.WindowActivationState != WindowActivationState.Deactivated;
        AppWindow.Changed += OnAppWindowChanged;
        Closed += (_, _) => SavePlacement();
        CaptureExcluded = CaptureProtection.Apply(this, App.Settings.Current.CaptureProtection);
    }

    /// <summary>Whether this window currently has activation.</summary>
    public bool IsActive { get; private set; }

    /// <summary>Whether this window is visible, not minimized, and currently active.</summary>
    public bool IsVisibleAndActive =>
        IsActive && AppWindow.IsVisible && AppWindow.Presenter is not OverlappedPresenter { State: OverlappedPresenterState.Minimized };

    /// <summary>Whether this window is currently hidden from screen capture.</summary>
    public bool CaptureExcluded { get; private set; }

    public nint Hwnd => WinRT.Interop.WindowNative.GetWindowHandle(this);

    public void SetCaptureProtection(bool enabled) => CaptureExcluded = CaptureProtection.Apply(this, enabled);

    /// <summary>Puts the window where it was last time, if that display is still there.</summary>
    private bool RestorePlacement()
    {
        if (App.Settings.Current.MainWindow is not { Width: > 0, Height: > 0 } saved)
            return false;
        var rect = new RectInt32(saved.X, saved.Y, saved.Width, saved.Height);
        // Monitors come and go: only onto a display the window still overlaps, and within its work area.
        if (DisplayArea.GetFromRect(rect, DisplayAreaFallback.None) is not { } area)
            return false;
        var work = area.WorkArea;
        rect.Width = Math.Min(rect.Width, work.Width);
        rect.Height = Math.Min(rect.Height, work.Height);
        rect.X = Math.Clamp(rect.X, work.X, work.X + work.Width - rect.Width);
        rect.Y = Math.Clamp(rect.Y, work.Y, work.Y + work.Height - rect.Height);
        AppWindow.MoveAndResize(rect);
        _maximized = saved.Maximized;
        return true;
    }

    private void OnAppWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (sender.Presenter is not OverlappedPresenter presenter || presenter.State == OverlappedPresenterState.Minimized)
            return;
        _maximized = presenter.State == OverlappedPresenterState.Maximized;
        if (!_maximized && sender.IsVisible && (args.DidPositionChange || args.DidSizeChange))
            _restored = new RectInt32(sender.Position.X, sender.Position.Y, sender.Size.Width, sender.Size.Height);
    }

    private void SavePlacement()
    {
        var placement = new WindowPlacement { X = _restored.X, Y = _restored.Y, Width = _restored.Width, Height = _restored.Height, Maximized = _maximized };
        try
        {
            App.Settings.Update(s => s.MainWindow = placement);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not worth failing the exit for.
        }
    }

    /// <summary>First show: maximizes the window again if it was maximized when it last closed.</summary>
    public void ApplyStartupState()
    {
        if (_maximized && !App.NoActivate && AppWindow.Presenter is OverlappedPresenter presenter)
            presenter.Maximize();
    }

    /// <summary>Shows the page matching the current vault state (welcome / unlock / vault).</summary>
    public void ShowState()
    {
        var vaults = App.Vaults;
        var page = vaults.Current switch
        {
            null => typeof(WelcomePage),
            { Unlocked: false } => typeof(UnlockPage),
            _ => typeof(ShellPage),
        };
        // Always re-create the page: no view state (revealed secrets, edit buffers) survives a lock.
        RootFrame.Navigate(page, null, new SuppressNavigationTransitionInfo());
        RootFrame.BackStack.Clear();
    }

    /// <summary>When the unlock page is showing a Hello-preferred vault, prompt Windows Hello for an external unlock request.</summary>
    public void PromptUnlockIfPreferred()
    {
        if (RootFrame.Content is UnlockPage page)
            page.TryPromptHelloFromExternalRequest();
    }

    /// <summary>The user returned from Windows lock or sleep/hibernate: let an open unlock page prompt Hello if waiting.</summary>
    public void NotifySessionReturned()
    {
        if (RootFrame.Content is UnlockPage page)
            page.OnSessionReturned();
    }

    private UIElement? _pageTitleBar;

    /// <summary>
    /// A page's own title bar in place of the window's: the vault shell's, with the menu button,
    /// search, the vault menu and Lock.
    /// </summary>
    public void UseTitleBar(UIElement bar)
    {
        _pageTitleBar = bar;
        AppTitleBar.Visibility = Visibility.Collapsed;
        SetTitleBar(bar);
    }

    /// <summary>
    /// Gives the window its own title bar back, unless another page took over meanwhile (a new shell
    /// can load before the old one unloads). Returns whether it did.
    /// </summary>
    public bool ReleaseTitleBar(UIElement bar)
    {
        if (!ReferenceEquals(_pageTitleBar, bar))
            return false;
        _pageTitleBar = null;
        AppTitleBar.Visibility = Visibility.Visible;
        try
        {
            SetTitleBar(AppTitleBar);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // The shell unloads as the window closes; a closed window takes no title bar.
        }
        return true;
    }

    /// <summary>Shows the Bitwarden login page (from the welcome page or the vault menus).</summary>
    public void ShowBitwardenLogin()
    {
        RootFrame.Navigate(typeof(BitwardenLoginPage), null, new SuppressNavigationTransitionInfo());
        RootFrame.BackStack.Clear();
    }

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint hwnd);

    /// <param name="asked">The user asked for the window from another program (the browser
    /// extension's Open Passw0rd): if Windows keeps it in the background anyway, take the focus.</param>
    public void BringToFront(bool asked = false)
    {
        if (App.NoActivate)
            return;
        if (AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized } presenter)
            presenter.Restore();
        Activate();
        if (asked && GetForegroundWindow() != Hwnd)
            TakeForeground(Hwnd);
    }

    /// <summary>
    /// Windows lets a background program's window come to the front only with the foreground
    /// program's say-so (the extension's host passes it on, but not always in time). Sharing the
    /// foreground window's input state for a moment makes Windows accept it.
    /// </summary>
    private static void TakeForeground(nint hwnd)
    {
        var foreground = GetForegroundWindow();
        var theirs = foreground == 0 ? 0u : GetWindowThreadProcessId(foreground, out _);
        var ours = GetCurrentThreadId();
        var attached = theirs != 0 && theirs != ours && AttachThreadInput(ours, theirs, true);
        try
        {
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);
        }
        finally
        {
            if (attached)
                AttachThreadInput(ours, theirs, false);
        }
    }

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint hwnd, out uint processId);

    [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
    private static partial uint GetCurrentThreadId();

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool AttachThreadInput(uint idAttach, uint idAttachTo, [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool attach);

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool BringWindowToTop(nint hwnd);

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hwnd);
}
