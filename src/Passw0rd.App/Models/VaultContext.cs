using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Models;

/// <summary>What an item list knows about its vault besides the items: folders and, for Bitwarden
/// accounts, the organizations and collections the account can see.</summary>
public sealed record VaultContext(
    IReadOnlyList<Folder> Folders,
    IReadOnlyList<Organization> Organizations,
    IReadOnlyList<Collection> Collections)
{
    public static readonly VaultContext Empty = new([], [], []);

    public bool HasOrganizations => Organizations.Count > 0;

    public static VaultContext From(ItemList list)
    {
        ArgumentNullException.ThrowIfNull(list);
        return new([.. list.Folders], [.. list.Organizations], [.. list.Collections]);
    }

    /// <summary>Collections of one organization that the account may add items to.</summary>
    public IEnumerable<Collection> WritableCollections(string organizationId) =>
        Collections.Where(c => c.OrganizationId == organizationId && !c.ReadOnly);
}
