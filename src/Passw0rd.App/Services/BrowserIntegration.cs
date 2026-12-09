using System.Text.Json;
using Microsoft.Win32;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>
/// The browser extension's connection (docs/BROWSER.md): registers passw0rd-nmhost.exe as the
/// native-messaging host of Chrome, Edge, Brave, Chromium and Firefox (per-user registry keys
/// pointing at manifests in the data folder) and starts the core's side.
/// </summary>
internal static class BrowserIntegration
{
    public const string HostName = "passw0rd.desktop";
    /// <summary>The extension's id in Chromium browsers (fixed by the public key in extension/manifests/chromium.json).</summary>
    public const string ChromiumExtensionId = "mlkmjkkncallblaemacjcgpemdokogel";
    public const string FirefoxExtensionId = "passw0rd@passw0rd.local";

    private static readonly string[] s_chromiumKeys =
    [
        @"Software\Google\Chrome\NativeMessagingHosts\" + HostName,
        @"Software\Microsoft\Edge\NativeMessagingHosts\" + HostName,
        @"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\" + HostName,
        @"Software\Chromium\NativeMessagingHosts\" + HostName,
    ];
    private const string FirefoxKey = @"Software\Mozilla\NativeMessagingHosts\" + HostName;

    private static string ManifestDir => Path.Combine(AppPaths.DataRoot, "NativeMessaging");

    /// <summary>The host program the core accepts connections from: next to Passw0rd.exe.</summary>
    public static string HostExe => Path.Combine(AppContext.BaseDirectory, "passw0rd-nmhost.exe");

    /// <summary>What browsers start. A packaged app's files are started through its execution alias.</summary>
    public static string LaunchPath
    {
        get
        {
#if !PASSW0RD_UNPACKAGED
            var alias = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "passw0rd-nmhost.exe");
            if (File.Exists(alias))
                return alias;
#endif
            return HostExe;
        }
    }

    public static bool HostInstalled => File.Exists(HostExe);

    private static void WriteManifest(string path, string allowedKey, string allowed)
    {
        using var stream = File.Create(path);
        using var json = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        json.WriteStartObject();
        json.WriteString("name", HostName);
        json.WriteString("description", "Passw0rd desktop app");
        json.WriteString("path", LaunchPath);
        json.WriteString("type", "stdio");
        json.WriteStartArray(allowedKey);
        json.WriteStringValue(allowed);
        json.WriteEndArray();
        json.WriteEndObject();
    }

    /// <summary>Writes the manifests and registry keys (again on every start: the app's path changes with updates).</summary>
    public static void Register()
    {
        Directory.CreateDirectory(ManifestDir);
        var chromium = Path.Combine(ManifestDir, "chromium.json");
        var firefox = Path.Combine(ManifestDir, "firefox.json");
        WriteManifest(chromium, "allowed_origins", $"chrome-extension://{ChromiumExtensionId}/");
        WriteManifest(firefox, "allowed_extensions", FirefoxExtensionId);
        foreach (var key in s_chromiumKeys)
        {
            using var k = Registry.CurrentUser.CreateSubKey(key);
            k.SetValue("", chromium);
        }
        using (var k = Registry.CurrentUser.CreateSubKey(FirefoxKey))
            k.SetValue("", firefox);
    }

    /// <summary>Removes what <see cref="Register"/> wrote (only keys that point at our manifests).</summary>
    public static void Unregister()
    {
        foreach (var key in s_chromiumKeys.Append(FirefoxKey))
        {
            using var k = Registry.CurrentUser.OpenSubKey(key);
            if (k?.GetValue("") is string target && target.StartsWith(ManifestDir, StringComparison.OrdinalIgnoreCase))
            {
                k.Dispose();
                Registry.CurrentUser.DeleteSubKeyTree(key, throwOnMissingSubKey: false);
            }
        }
        try
        {
            if (Directory.Exists(ManifestDir))
                Directory.Delete(ManifestDir, recursive: true);
        }
        catch (IOException)
        {
            // A browser has a manifest open; it is rewritten or removed next time.
        }
    }

    /// <summary>"a.com, b.com" lines → domain sets (sets of one are ignored by the core).</summary>
    public static List<IReadOnlyList<string>> ParseDomains(IEnumerable<string> lines) =>
        lines.Select(l => (IReadOnlyList<string>)l.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(d => d.ToLowerInvariant()).Distinct().ToList())
            .Where(s => s.Count > 1)
            .ToList();

    /// <summary>Applies the settings: registers and starts serving, or stops and unregisters.</summary>
    public static async Task<BrowserIntegrationStatus> ApplyAsync()
    {
        var s = App.Settings.Current;
        if (s.BrowserIntegration)
        {
            if (!HostInstalled)
                return new BrowserIntegrationStatus { Error = "passw0rd-nmhost.exe is missing next to Passw0rd.exe. Reinstall Passw0rd." };
            try
            {
                Register();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                return new BrowserIntegrationStatus { Error = "Couldn't register with the browsers: " + e.Message };
            }
        }
        var status = await App.Core.SetBrowserIntegrationAsync(
            s.BrowserIntegration, (UriMatch)s.DefaultUriMatch, ParseDomains(s.EquivalentDomains), HostExe,
            (uint)Math.Max(0, s.ClipboardClearSeconds));
        if (!s.BrowserIntegration)
            Unregister();
        return status;
    }
}
