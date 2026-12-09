using System.Runtime.InteropServices.WindowsRuntime;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Passw0rd.Core;

namespace Passw0rd.App.Services;

/// <summary>The icon shown for one website (shared by every item of that site).</summary>
public sealed partial class IconSlot : ObservableObject
{
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSource), nameof(NoSource))]
    public partial ImageSource? Source { get; set; }

    public bool HasSource => Source is not null;
    public bool NoSource => Source is null;
}

/// <summary>
/// Website icons for item lists, when the user turned them on. The core downloads, decodes and
/// caches them (encrypted); this only turns its BGRA bitmaps into WinUI images.
/// </summary>
internal static class IconCache
{
    private static readonly Dictionary<string, IconSlot> s_slots = new(StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> s_asked = new(StringComparer.OrdinalIgnoreCase);
    private static readonly IconSlot s_none = new();

    public static bool Enabled => App.Settings.Current.ShowWebsiteIcons;

    /// <summary>"example.com" for "https://www.example.com/login" (empty when there is no host).</summary>
    public static string DomainOf(string? uri)
    {
        if (string.IsNullOrWhiteSpace(uri))
            return "";
        var text = uri.Contains("://", StringComparison.Ordinal) ? uri : "https://" + uri;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var u) || (u.Scheme != "https" && u.Scheme != "http") || u.HostNameType != UriHostNameType.Dns)
            return "";
        var host = u.Host.ToLowerInvariant();
        return host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host;
    }

    public static IconSlot Slot(string domain)
    {
        if (domain.Length == 0)
            return s_none;
        if (!s_slots.TryGetValue(domain, out var slot))
        {
            slot = new IconSlot();
            s_slots[domain] = slot;
        }
        return slot;
    }

    /// <summary>Fetches icons for domains not asked for yet (no-op while icons are off).</summary>
    public static async Task LoadAsync(string vaultId, IEnumerable<string> domains)
    {
        if (!Enabled)
            return;
        var wanted = domains.Where(d => d.Length > 0 && s_asked.Add(d)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        for (var i = 0; i < wanted.Count; i += 100)
        {
            var batch = wanted.Skip(i).Take(100).ToList();
            try
            {
                var list = await App.Core.GetIconsAsync(vaultId, batch);
                foreach (var icon in list.Icons)
                    Slot(icon.Domain).Source = ToBitmap((int)icon.Size, icon.Bgra.ToByteArray());
            }
            catch (CoreException)
            {
                // Offline or the service failed: those items keep their type glyph.
                foreach (var d in batch)
                    s_asked.Remove(d);
            }
        }
    }

    private static WriteableBitmap ToBitmap(int size, byte[] bgra)
    {
        var bitmap = new WriteableBitmap(size, size);
        using (var stream = bitmap.PixelBuffer.AsStream())
            stream.Write(bgra, 0, Math.Min(bgra.Length, size * size * 4));
        bitmap.Invalidate();
        return bitmap;
    }

    /// <summary>Icons turned off or cache cleared: drop every icon shown.</summary>
    public static void Reset()
    {
        foreach (var slot in s_slots.Values)
            slot.Source = null;
        s_asked.Clear();
    }
}
