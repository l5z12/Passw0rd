using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>
/// What the browser extension asked the window to show: a login ("View in Passw0rd") or a new
/// login for a site ("New login for …"). The vault's shell page takes it once it is on screen;
/// for another vault, that vault opens first. A request for a locked vault waits for the unlock,
/// for a few minutes at most.
/// </summary>
internal static class BrowserRequests
{
    private static readonly TimeSpan s_keep = TimeSpan.FromMinutes(5);
    private static ShowWindowEvent? s_pending;
    private static DateTime s_at;

    /// <summary>A shell page that is already showing the right vault takes the request.</summary>
    public static event EventHandler? Arrived;

    public static void Arrive(ShowWindowEvent request)
    {
        if (request.Reason is not ("view" or "new_login"))
            return;
        s_pending = request;
        s_at = DateTime.UtcNow;
        var vaults = App.Vaults;
        var target = request.Reason == "view"
            ? request.VaultId
            // A new login goes to the open vault, or else the first unlocked one.
            : vaults.IsCurrentUnlocked ? vaults.Current!.Id : vaults.Vaults.FirstOrDefault(v => v.Unlocked)?.Id;
        if (target is not null && vaults.Current?.Id != target)
        {
            // Its shell page takes the request when it loads.
            vaults.Select(target);
            return;
        }
        Arrived?.Invoke(null, EventArgs.Empty);
    }

    /// <summary>The waiting request for this (unlocked) vault, once.</summary>
    public static ShowWindowEvent? Take(string vaultId)
    {
        var request = s_pending;
        if (request is null)
            return null;
        if (DateTime.UtcNow - s_at > s_keep)
        {
            s_pending = null;
            return null;
        }
        if (request.Reason == "view" && request.VaultId != vaultId)
            return null;
        s_pending = null;
        return request;
    }
}
