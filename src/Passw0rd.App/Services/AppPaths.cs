namespace Passw0rd.App.Services;

/// <summary>Per-user storage locations.</summary>
internal static class AppPaths
{
    private static readonly Lazy<string> s_dataRoot = new(ResolveDataRoot);

    /// <summary>Root of all per-user app data (vault caches, settings). Never roams.</summary>
    public static string DataRoot => s_dataRoot.Value;

    private static string ResolveDataRoot()
    {
#if DEBUG
        // UI tests run against a throwaway data folder (never the user's real one).
        if (Environment.GetEnvironmentVariable("PASSW0RD_DATA_DIR") is { Length: > 0 } overridden)
        {
            Directory.CreateDirectory(overridden);
            return overridden;
        }
#endif
#if PASSW0RD_UNPACKAGED
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Passw0rd");
#else
        var root = Windows.Storage.ApplicationData.Current.LocalFolder.Path;
#endif
        Directory.CreateDirectory(root);
        return root;
    }
}
