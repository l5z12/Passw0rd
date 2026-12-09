#if PASSW0RD_UNPACKAGED
using Microsoft.Win32;
#endif

namespace Passw0rd.App.Services;

/// <summary>
/// Duo two-step login ends in the browser: the web vault's connector page opens
/// <c>bitwarden://duo-callback?code=…&amp;state=…</c>, as it does for Bitwarden's own desktop app.
/// Windows starts Passw0rd with that link (the package manifest declares the link type); a second
/// instance hands it to the running one (<c>Program</c> → <c>App.OnRedirectedActivation</c>),
/// which delivers it here. The login page waiting for Duo submits it, and the core checks it.
/// </summary>
internal static class DuoCallback
{
    private const string Scheme = "bitwarden";

    /// <summary>Set by the login page; returns whether it took the link.</summary>
    public static Func<Uri, bool>? Handler { get; set; }

    public static bool IsCallback(Uri uri) =>
        uri.Scheme.Equals(Scheme, StringComparison.OrdinalIgnoreCase)
        && uri.Host.Equals("duo-callback", StringComparison.OrdinalIgnoreCase);

    /// <summary>Delivers a link Windows activated the app with. UI thread only.</summary>
    public static void Deliver(Uri uri)
    {
        if (!IsCallback(uri) || Handler?.Invoke(uri) == true)
            return;
        // Usually the login expired, or Passw0rd was closed while the browser was open.
        _ = Dialogs.InfoAsync("Duo", "Passw0rd received a Duo approval, but no login is waiting for one. Log in again.");
    }

#if PASSW0RD_UNPACKAGED
    private const string ClassesKey = @"Software\Classes\" + Scheme;
    private static bool s_registered;

    /// <summary>
    /// Unpackaged builds have no manifest, so the link type is registered for the current user
    /// while the login page is open, and removed at exit. This is the classic registration, not
    /// ActivationRegistrationManager: that one goes through OpenWithProgids (which can make
    /// Windows ask which app to use) and leaves the scheme key behind when unregistering, where
    /// it looks like a packaged app's. If the link type exists and is not ours (Bitwarden's own
    /// app, packaged or not), it is left alone; the Duo result can still be pasted.
    /// </summary>
    public static void Register()
    {
        if (s_registered || Environment.ProcessPath is not { } exe)
            return;
        using (var existing = Registry.ClassesRoot.OpenSubKey(Scheme))
        {
            if (existing is not null)
            {
                // Ours from a run that did not exit cleanly: take it over.
                s_registered = IsOurs(existing, exe);
                return;
            }
        }
        using var key = Registry.CurrentUser.CreateSubKey(ClassesKey);
        key.SetValue(null, "URL:" + Scheme);
        key.SetValue("URL Protocol", "");
        using (var icon = key.CreateSubKey("DefaultIcon"))
            icon.SetValue(null, exe + ",0");
        using (var command = key.CreateSubKey(@"shell\open\command"))
        {
            // The form Windows App SDK turns into a protocol activation (GetActivatedEventArgs).
            command.SetValue(null, $"\"{exe}\" \"----ms-protocol:%1\"");
        }
        s_registered = true;
    }

    private static bool IsOurs(RegistryKey scheme, string exe)
    {
        using var command = scheme.OpenSubKey(@"shell\open\command");
        return command?.GetValue(null) is string line && line.StartsWith($"\"{exe}\"", StringComparison.OrdinalIgnoreCase);
    }

    public static void Unregister()
    {
        if (!s_registered || Environment.ProcessPath is not { } exe)
            return;
        s_registered = false;
        using (var key = Registry.CurrentUser.OpenSubKey(ClassesKey))
        {
            if (key is null || !IsOurs(key, exe))
                return;
        }
        Registry.CurrentUser.DeleteSubKeyTree(ClassesKey, throwOnMissingSubKey: false);
    }
#else
    public static void Register()
    {
        // Declared in Package.appxmanifest.
    }

    public static void Unregister()
    {
    }
#endif
}
