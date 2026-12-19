using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;
using Passw0rd.Platform;
using Passw0rd.App.Views;

namespace Passw0rd.App;

public partial class App : Application
{
    public App()
    {
        InitializeComponent();
        UnhandledException += OnUnhandledException;
#if DEBUG
        // PASSW0RD_DEBUG_LOG=<file>: log first-chance exceptions (developer diagnostics only).
        if (Environment.GetEnvironmentVariable("PASSW0RD_DEBUG_LOG") is { Length: > 0 } log)
        {
            AppDomain.CurrentDomain.FirstChanceException += (_, e) =>
            {
                try { File.AppendAllText(log, $"{DateTime.Now:HH:mm:ss.fff} {e.Exception.GetType().Name}: {e.Exception.Message}\n{Environment.StackTrace}\n\n"); }
                catch (IOException) { }
            };
        }
#endif
    }

    public static MainWindow Window { get; private set; } = null!;

    public static SettingsService Settings { get; private set; } = null!;

    public static VaultService Vaults { get; private set; } = null!;

    private static AutoLockService? s_autoLock;

    /// <summary>The Rust core. Initialized before the first window is created.</summary>
    public static CoreClient Core => CoreClient.Current ?? throw new InvalidOperationException("Core not initialized.");

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        Settings = new SettingsService();
        if (Settings.Current.Language.Length > 0)
        {
            try
            {
                Microsoft.Windows.Globalization.ApplicationLanguages.PrimaryLanguageOverride = Settings.Current.Language;
            }
            catch (ArgumentException)
            {
                // An unknown language tag: keep Windows' language.
            }
        }
        var ui = DispatcherQueue.GetForCurrentThread();
        Vaults = new VaultService(ui, Settings);

        var config = new InitConfig
        {
            DataDir = AppPaths.DataRoot,
            AppVersion = typeof(App).Assembly.GetName().Version?.ToString() ?? "0.0.0",
        };
#if DEBUG
        // UI tests approve login requests without the real Windows Hello prompt. Release builds
        // ignore the variable: another program could start Passw0rd with it set.
        if (Environment.GetEnvironmentVariable("PASSW0RD_UITEST_NO_HELLO") == "1")
            config.TestWithoutWindowsHello = true;
#endif
        var core = CoreClient.Initialize(config, evt => Vaults.OnCoreEvent(evt));
        core.SecretLimitReached = SecretLimitDialog.AskAsync;
        core.ServerRootChanged = ServerRootDialog.AskAsync;
        // Before any window: security settings changed outside Passw0rd go back to the defaults.
        await Settings.CheckProtectedAsync();

        Window = new MainWindow();
        Window.Closed += (_, _) => Shutdown();
        ThemeService.Apply(Settings.Current.Theme);
        SetUpTray();
        // Windows started Passw0rd for a passkey request: only the passkey window shows. At sign-in
        // with a tray option on, Passw0rd starts in the notification area.
        var toTray = StartupService.StartedAtSignIn() && (Settings.Current.MinimizeToTray || Settings.Current.CloseToTray);
        if (!PluginActivated && !toTray)
            ShowMainWindow();
        else if (toTray)
            s_tray?.Show();

#if DEBUG
        // Debug builds trace passkey provider calls to LocalState (packaged) or the data folder.
        var passkeyLog = Path.Combine(AppPaths.DataRoot, "passkey-debug.log");
        PasskeyPlugin.Trace = line =>
        {
            try { File.AppendAllText(passkeyLog, $"{DateTime.Now:HH:mm:ss.fff} [{Environment.ProcessId}] {line}\n"); }
            catch (IOException) { }
        };
        PasskeyPlugin.Trace($"start, plugin activated: {PluginActivated}");
#endif
        // Passkey requests from Windows (the running instance answers them; see PasskeyBroker).
        Passkeys = new PasskeyBroker(ui);
        Passkeys.RequestEnded += (_, _) => OnPasskeyRequestEnded();
        _ = PasskeyPlugin.Start(PasskeyBroker.Clsid, Passkeys);

        s_autoLock = new AutoLockService(Settings, Vaults, ui, Window.Hwnd, Window.AppWindow);
        s_autoLock.Returned += (_, _) => Window.NotifySessionReturned();
        Vaults.StateChanged += (_, _) => LoginRequestDialogs.OnVaultsChanged();
        Vaults.StateChanged += (_, _) => UpdatePasskeyAutofill();
        Vaults.ContentChanged += (_, _) => UpdatePasskeyAutofill();
        Vaults.Notice += async (_, message) => await Dialogs.NoticeAsync("Passw0rd", message);
        Vaults.LoginRequested += (_, vaultId) => LoginRequestDialogs.OnRequested(vaultId);
        Vaults.SshRequested += (_, request) => Views.SshApprovalWindow.Show(request);
        Vaults.BrowserPairingRequested += (_, request) => Views.BrowserPairingWindow.Show(request);
        Vaults.BrowserFillLimitReached += (_, request) => Views.BrowserFillLimitWindow.Show(request);
        Vaults.ShowWindowRequested += (_, request) =>
        {
            if (!s_mainWindowShown)
                ShowMainWindow();
            // The browser extension asked (Open Passw0rd, Unlock, View in Passw0rd, New login):
            // the user expects the window in front, not flashing in the taskbar.
            RestoreFromTray(asked: true);
            BrowserRequests.Arrive(request);
            if (request.Reason == "unlock")
                Window.PromptUnlockIfPreferred();
        };
        Vaults.StatusUpdated += (_, info) => LoginRequestDialogs.OnStatusUpdated(info);
        Vaults.StatusUpdated += (_, info) => ServerRootDialog.OnStatusUpdated(info);
        AppInstance.GetCurrent().Activated += OnRedirectedActivation;

        await Vaults.InitializeAsync();
        if (Settings.Current.SshAgent && !PluginActivated)
            _ = StartSshAgentAsync();
        if (Settings.Current.BrowserIntegration && !PluginActivated)
            _ = StartBrowserIntegrationAsync();
        if (!PluginActivated)
            _ = RefreshPasskeyProviderAsync();
        Vaults.StateChanged += (_, _) => Window.ShowState();
        Window.ShowState();
        Passkeys.MarkReady();
        if (Settings.ProtectedSettingsReset && !PluginActivated)
            await Dialogs.InfoAsync(
                "Security settings reset",
                "Passw0rd's security settings (auto-lock, clipboard clearing, screen-capture protection) were changed outside Passw0rd, or before Windows Hello protected them, so the defaults apply again. Set them again in Settings; Windows Hello confirms each change.");
        ScheduleHeadlessExit();

        // Started by a link (a Duo result arriving after Passw0rd was closed).
        if (ProtocolUri(AppInstance.GetCurrent().GetActivatedEventArgs()) is { } uri)
            DuoCallback.Deliver(uri);
    }

    private static async Task StartBrowserIntegrationAsync()
    {
        try
        {
            // Registers again too: the app's path changes with updates.
            await BrowserIntegration.ApplyAsync();
        }
        catch (Passw0rd.Core.CoreException)
        {
            // Settings shows why it is not running.
        }
    }

    private static async Task StartSshAgentAsync()
    {
        try
        {
            await Core.SetSshAgentAsync(true);
        }
        catch (Passw0rd.Core.CoreException)
        {
            // Settings shows why it is not running.
        }
    }

    /// <summary>
    /// Refreshes an existing Windows passkey provider registration so updated capabilities
    /// (authenticatorGetInfo) take effect after an app upgrade without registering anew.
    /// </summary>
    private static async Task RefreshPasskeyProviderAsync()
    {
        if (CoreClient.Current is not { } core)
            return;
        try
        {
            var status = await core.PasskeyProviderStatusAsync();
            if (!status.Registered)
                return;
            var logo = Convert.ToBase64String(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "Assets", "PasskeyLogo.svg")));
            if (CoreClient.Current is not { } liveCore)
                return;
            await liveCore.PasskeyProviderRegisterAsync(true, logo, logo, updateOnly: true);
            UpdatePasskeyAutofill();
        }
        catch (Exception ex) when (ex is CoreException or IOException or UnauthorizedAccessException or ObjectDisposedException or InvalidOperationException)
        {
            // Best effort (e.g. unpackaged dev builds or app shutting down during startup).
        }
    }

    /// <summary>Windows' passkey requests (null before launch finishes).</summary>
    internal static PasskeyBroker? Passkeys { get; private set; }

    /// <summary>Windows started this process for a passkey request (the package's COM server entry).</summary>
    internal static bool PluginActivated { get; } =
        Environment.GetCommandLineArgs().Any(a => string.Equals(a, "-PluginActivated", StringComparison.OrdinalIgnoreCase));

    private static bool s_mainWindowShown;
    private static DispatcherQueueTimer? s_pluginExit;
    private static DispatcherQueueTimer? s_autofill;

    /// <summary>
    /// A process Windows started only for passkeys quits a minute after its last request, so no
    /// unlocked vault lingers in a hidden window; showing the main window keeps it running.
    /// </summary>
    private static void OnPasskeyRequestEnded()
    {
        UpdatePasskeyAutofill();
        ScheduleHeadlessExit();
    }

    private static void ScheduleHeadlessExit()
    {
        if (!PluginActivated || s_mainWindowShown)
            return;
        if (s_pluginExit is null)
        {
            s_pluginExit = Window.DispatcherQueue.CreateTimer();
            s_pluginExit.Interval = TimeSpan.FromMinutes(1);
            s_pluginExit.IsRepeating = false;
            s_pluginExit.Tick += static (_, _) =>
            {
                // A request still open is answered first; its end schedules this again.
                if (!s_mainWindowShown && !PasskeyWindow.IsOpen)
                    Window.Close();
            };
        }
        s_pluginExit.Stop();
        s_pluginExit.Start();
    }

    /// <summary>Refreshes Windows' passkey autofill list shortly after vaults change (batched).</summary>
    private static void UpdatePasskeyAutofill()
    {
        if (Window is null)
            return;
        if (s_autofill is null)
        {
            s_autofill = Window.DispatcherQueue.CreateTimer();
            s_autofill.Interval = TimeSpan.FromSeconds(2);
            s_autofill.IsRepeating = false;
            s_autofill.Tick += static async (_, _) =>
            {
                // The timer can still fire while the app exits, after the core is gone.
                if (CoreClient.Current is not { } core)
                    return;
                try
                {
                    await core.PasskeyAutofillAsync(Settings.Current.PasskeyAutofill);
                }
                catch (CoreException)
                {
                    // Best effort: the list catches up with the next change.
                }
            };
        }
        s_autofill.Stop();
        s_autofill.Start();
    }

#if DEBUG
    /// <summary>
    /// UI tests drive the app through UI Automation, which needs no keyboard focus. Never
    /// activating the window keeps the person at the keyboard typing into their own window
    /// instead of into the test app.
    /// </summary>
    internal static bool NoActivate { get; } = Environment.GetEnvironmentVariable("PASSW0RD_UITEST_NOACTIVATE") == "1";

    /// <summary>
    /// UI tests play the browser of a single sign-on themselves: the app appends the page it would
    /// open to this file instead of opening the person's browser.
    /// </summary>
    internal static string? UiTestBrowser { get; } = Environment.GetEnvironmentVariable("PASSW0RD_UITEST_BROWSER") is { Length: > 0 } f ? f : null;
#else
    internal static bool NoActivate => false;
    internal static string? UiTestBrowser => null;
#endif

    private static void ShowMainWindow()
    {
        s_mainWindowShown = true;
        if (NoActivate)
        {
            Window.AppWindow.Show(activateWindow: false);
        }
        else
        {
            Window.ApplyStartupState();
            Window.Activate();
        }
    }

    private static TrayIcon? s_tray;
    private static bool s_exiting;

    /// <summary>The notification-area icon and the minimize / close to tray behaviour.</summary>
    private static void SetUpTray()
    {
        s_tray = new TrayIcon(Window.Hwnd, Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico"));
        s_tray.OpenRequested += (_, _) => RestoreFromTray();
        s_tray.LockRequested += async (_, _) => await Vaults.LockAllAsync();
        s_tray.ExitRequested += (_, _) =>
        {
            s_exiting = true;
            Window.Close();
        };
        UpdateTray();
        Settings.Changed += (_, _) => UpdateTray();
        Window.AppWindow.Closing += (sender, args) =>
        {
            if (s_exiting || !Settings.Current.CloseToTray)
                return;
            args.Cancel = true;
            s_tray.Show();
            sender.Hide();
        };
        Window.AppWindow.Changed += (sender, args) =>
        {
            if (args.DidPresenterChange || !Settings.Current.MinimizeToTray)
                return;
            if (sender.Presenter is Microsoft.UI.Windowing.OverlappedPresenter { State: Microsoft.UI.Windowing.OverlappedPresenterState.Minimized } && sender.IsVisible)
            {
                s_tray.Show();
                sender.Hide();
            }
        };
    }

    private static void UpdateTray()
    {
        if (s_tray is null)
            return;
        if (Settings.Current.MinimizeToTray || Settings.Current.CloseToTray)
            s_tray.Show();
        else if (Window.AppWindow.IsVisible)
            s_tray.Hide();
    }

    /// <summary>Shows the main window again (tray icon, a second launch, the browser extension).</summary>
    public static void RestoreFromTray(bool asked = false)
    {
        if (!s_mainWindowShown)
            Window.ApplyStartupState();
        if (!Window.AppWindow.IsVisible)
            Window.AppWindow.Show();
        Window.BringToFront(asked);
        s_mainWindowShown = true;
        UpdateTray();
    }

    private static void Shutdown()
    {
        s_tray?.Dispose();
        PasskeyPlugin.Stop();
        s_autoLock?.Dispose();
        CoreClient.Current?.Dispose();
        DuoCallback.Unregister();
    }

    private static Uri? ProtocolUri(AppActivationArguments args) =>
        args.Kind == ExtendedActivationKind.Protocol && args.Data is Windows.ApplicationModel.Activation.IProtocolActivatedEventArgs p ? p.Uri : null;

    private static void OnRedirectedActivation(object? sender, AppActivationArguments e)
    {
        // A second launch was redirected here: bring the existing window forward, and hand over
        // the link it was started with, if any.
        var uri = ProtocolUri(e);
        Window?.DispatcherQueue.TryEnqueue(() =>
        {
            if (!s_mainWindowShown)
                ShowMainWindow();
            RestoreFromTray();
            if (uri is not null)
                DuoCallback.Deliver(uri);
        });
    }

    private static void OnUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
#if DEBUG
        // Developer aid only: exception text never contains vault data, but release builds still
        // write nothing to disk.
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "passw0rd-crash.txt"), $"{e.Message}\n{e.Exception}");
#endif
        // Fail closed: never keep running in an unknown state with vault material loaded.
        // Dispose the core first so key material is zeroized before the process dies.
        CoreClient.Current?.Dispose();
    }
}
