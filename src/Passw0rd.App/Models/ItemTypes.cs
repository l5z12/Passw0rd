using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Models;

/// <summary>What the items page shows; <paramref name="SelectId"/> opens that item.</summary>
public sealed record ItemsQuery(string Title, ItemFilter Filter, string? SelectId = null)
{
    /// <summary>The title bar's search when the list opens: it carries over from list to list.</summary>
    public string Query { get; init; } = "";

    /// <summary>Start a new login for this site when the list opens (the browser extension's New login).</summary>
    public NewLoginRequest? NewLogin { get; init; }
}

/// <summary>A new login for a website: its address and a name for it.</summary>
public sealed record NewLoginRequest(string Url, string Name);

public static class ItemTypes
{
    public static readonly ItemType[] All =
    [
        ItemType.Login, ItemType.Card, ItemType.Identity, ItemType.SecureNote, ItemType.SshKey,
        ItemType.BankAccount, ItemType.DriversLicense, ItemType.Passport,
    ];

    public static string Name(ItemType t) => t switch
    {
        ItemType.Login => "Login",
        ItemType.Card => "Card",
        ItemType.Identity => "Identity",
        ItemType.SecureNote => "Secure note",
        ItemType.SshKey => "SSH key",
        ItemType.BankAccount => "Bank account",
        ItemType.DriversLicense => "Driver's license",
        ItemType.Passport => "Passport",
        _ => "Item",
    };

    public static string PluralName(ItemType t) => t switch
    {
        ItemType.Login => "Logins",
        ItemType.Card => "Cards",
        ItemType.Identity => "Identities",
        ItemType.SecureNote => "Secure notes",
        ItemType.SshKey => "SSH keys",
        ItemType.BankAccount => "Bank accounts",
        ItemType.DriversLicense => "Driver's licenses",
        ItemType.Passport => "Passports",
        _ => "Items",
    };

    public static string Glyph(ItemType t) => t switch
    {
        ItemType.Login => "\uE774",
        ItemType.Card => "\uE8C7",
        ItemType.Identity => "\uE77B",
        ItemType.SecureNote => "\uE70B",
        ItemType.SshKey => "\uE8D7",
        ItemType.BankAccount => "\uE825",
        ItemType.DriversLicense => "\uE804",
        ItemType.Passport => "\uE909",
        _ => "\uE7C3",
    };

    public static ItemType Of(Item item) => item.DataCase switch
    {
        Item.DataOneofCase.Login => ItemType.Login,
        Item.DataOneofCase.Card => ItemType.Card,
        Item.DataOneofCase.Identity => ItemType.Identity,
        Item.DataOneofCase.SecureNote => ItemType.SecureNote,
        Item.DataOneofCase.SshKey => ItemType.SshKey,
        Item.DataOneofCase.BankAccount => ItemType.BankAccount,
        Item.DataOneofCase.DriversLicense => ItemType.DriversLicense,
        Item.DataOneofCase.Passport => ItemType.Passport,
        _ => ItemType.Unspecified,
    };

    /// <summary>An empty item of the given type.</summary>
    public static Item New(ItemType t)
    {
        var item = new Item();
        switch (t)
        {
            case ItemType.Login: item.Login = new Login(); break;
            case ItemType.Card: item.Card = new Card(); break;
            case ItemType.Identity: item.Identity = new Identity(); break;
            case ItemType.SshKey: item.SshKey = new SshKey(); break;
            case ItemType.BankAccount: item.BankAccount = new BankAccount(); break;
            case ItemType.DriversLicense: item.DriversLicense = new DriversLicense(); break;
            case ItemType.Passport: item.Passport = new Passport(); break;
            default: item.SecureNote = new SecureNote(); break;
        }
        return item;
    }
}
