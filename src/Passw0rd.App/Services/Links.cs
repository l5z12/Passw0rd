using Passw0rd.Core;

namespace Passw0rd.App.Services;

/// <summary>
/// Opens links. Passw0rd can't start programs itself (hardening: no child processes), so the core
/// has Explorer open them, and only web, email and Windows settings links.
/// </summary>
internal static class Links
{
    /// <summary>Opens <paramref name="uri"/>; shows why when it can't.</summary>
    public static async Task<bool> OpenAsync(Uri uri)
    {
        try
        {
            await App.Core.OpenLinkAsync(uri.AbsoluteUri);
            return true;
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't open the link", ex);
            return false;
        }
    }
}
