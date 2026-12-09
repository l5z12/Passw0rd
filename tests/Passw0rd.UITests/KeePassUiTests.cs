// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.Tools;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.UITests;

/// <summary>
/// A KeePass database in the app: the expiry notice after unlocking, expiry search and health
/// cards, "Expire now", inserting a field reference, and replacing references when their
/// target is deleted for good.
/// </summary>
[Trait("Category", "UI")]
[Collection("App")]
public sealed class KeePassUiTests : AppSession
{
    private const string MasterPassword = "ui-test keepass password 1";
    private const long Day = 24L * 60 * 60 * 1000;

    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    /// <summary>A .kdbx with a router login to refer to, a guest login to refer from, one
    /// expired note and one login expiring in two days.</summary>
    private static string CreateFixtureDatabase(string dir)
    {
        var path = Path.Combine(dir, "UiTest.kdbx");
        using var core = CoreClient.Initialize(new InitConfig { DataDir = Path.Combine(dir, "fixture-core"), AppVersion = "uitest" });
        using var pw = new SecureInputBuffer();
        foreach (var c in MasterPassword)
            pw.Append(c);
        var created = core.CreateKeePassDatabaseAsync(path, "UI test database", pw, null, null, decryptionTimeMs: 100).GetAwaiter().GetResult();
        var id = created.Vault.Id;
        void Save(Item item) => core.SaveItemAsync(id, item, keepBlankSecrets: false).GetAwaiter().GetResult();
        Save(new Item { Name = "Router", Login = new Login { Username = "admin", Password = "r0uter!" } });
        Save(new Item { Name = "Guest Wi-Fi", Login = new Login { Username = "guest" } });
        Save(new Item { Name = "Old card", Notes = "Expired two days ago.", SecureNote = new SecureNote(), ExpiryDate = Now - 2 * Day });
        Save(new Item { Name = "Renew soon", Login = new Login { Username = "renew" }, ExpiryDate = Now + 2 * Day });
        Save(new Item { Name = "Far off", Login = new Login { Username = "later" }, ExpiryDate = Now + 200 * Day });
        Save(new Item { Name = "Next month", Login = new Login { Username = "soon" }, ExpiryDate = Now + 20 * Day });
        core.CloseVaultAsync(id).GetAwaiter().GetResult();
        return path;
    }

    [Fact]
    public void Expiry_and_field_references() => Run(Scenario);

    private void Scenario()
    {
        var path = CreateFixtureDatabase(Root);
        var dataDir = Path.Combine(Root, "app-data");
        Directory.CreateDirectory(dataDir);
        var quoted = System.Text.Json.JsonSerializer.Serialize(path);
        File.WriteAllText(Path.Combine(dataDir, "settings.json"),
            $$"""{ "RecentVaults": [ {{quoted}} ], "LastVaultPath": {{quoted}}, "AutoLockMinutes": 0, "ClipboardClearSeconds": 0 }""");

        var window = Launch(dataDir);
        var cf = Cf;

        var secret = Find("Secret", "the unlock box");
        secret.Patterns.Value.Pattern.SetValue(MasterPassword);
        Find("UnlockButton", "the unlock button").AsButton().Invoke();
        Find("Nav", "the vault shell", 30);

        // After the first unlock: a toast counts what expired or expires within 3 days, and its
        // Show button searches for them (KeePassXC's is:expired-3).
        Wait(() => window.FindFirstDescendant(cf.ByName("2 items have expired or expire within 3 days")), "the expiry notice", 10);
        Shot("kp-01-expiry-notice");
        FindName("Show", ControlType.Button, "the notice's Show button", 5).AsButton().Invoke();
        Wait(() => SearchText() == "is:expired-3" ? "ok" : null, "the expiry search in the search box", 5);
        Wait(() => ListNames() is { Count: 2 } n && n.Contains("Old card") && n.Contains("Renew soon") ? "ok" : null, "only the two expiring items");
        Shot("kp-02-expiry-search");

        // is:expired alone: only what has expired.
        Search("is:expired");
        Wait(() => ListNames() is { Count: 1 } n && n[0] == "Old card" ? "ok" : null, "only the expired item");
        Search("");
        Wait(() => ListNames().Count == 6 ? "ok" : null, "all six items");

        // Expire now (the editor's In… menu).
        SelectRow("Renew soon");
        FindName("Edit", ControlType.Button, "the Edit button").AsButton().Invoke();
        OpenMenu(FindName("Expiry presets", ControlType.Button, "the expiry presets"), "Now").AsMenuItem().Invoke();
        Shot("kp-03-expire-now");
        FindName("Save", ControlType.Button, "the Save button").AsButton().Invoke();
        Find("List", "the item list");
        Search("is:expired");
        Wait(() => ListNames() is { Count: 2 } n && n.Contains("Renew soon") ? "ok" : null, "the item expired just now");
        Search("");
        Wait(() => ListNames().Count == 6 ? "ok" : null, "all six items again");

        // Health: expired and soon-expiring cards.
        Navigate("Health", () => MainWindow!.FindFirstDescendant(Cf.ByAutomationId("RunButton")));
        var run = Find("RunButton", "the health check button");
        foreach (var optional in new[] { "ExposedBox", "TwoFactorBox" })
        {
            var box = Find(optional, optional);
            if (box.Patterns.Toggle.Pattern.ToggleState.Value == ToggleState.On)
                box.Patterns.Toggle.Pattern.Toggle();
        }
        run.AsButton().Invoke();
        var expired = FindName("Expired: 2", ControlType.ListItem, "the Expired card", 30);
        FindName("Expire within 30 days: 1", ControlType.ListItem, "the expiring card");
        // Only the router has a password: singular.
        Wait(() => MainWindow!.FindAllDescendants(Cf.ByControlType(ControlType.Text)).FirstOrDefault(t => Name(t).StartsWith("1 password checked at", StringComparison.Ordinal)), "the checked count", 5);
        // A card filters the list to its items.
        expired.Patterns.SelectionItem.Pattern.Select();
        FindName("Expired 2 days ago", ControlType.Text, "the expired item's issue");
        FindName("Expired today", ControlType.Text, "the item expired just now");
        Wait(() => MainWindow!.FindFirstDescendant(Cf.ByName("Weak password")) is null ? "ok" : null, "the weak password to be filtered out", 5);
        Shot("kp-04-health");

        // Insert a field reference: the guest login shows the router's user name and password.
        Navigate("All items", () => ListNames().Contains("Guest Wi-Fi") ? "ok" : null);
        SelectRow("Guest Wi-Fi");
        FindName("Edit", ControlType.Button, "the Edit button").AsButton().Invoke();
        InsertReference("Router", field: "User name", into: "Username");
        var username = window.FindFirstDescendant(cf.ByName("Username").And(cf.ByControlType(ControlType.Edit)));
        // The dialog leaves the UI tree a moment before its result is applied.
        Wait(() => System.Text.RegularExpressions.Regex.IsMatch(username.Patterns.Value.Pattern.Value.Value, "^\\{REF:U@I:[0-9a-f]{32}\\}$") ? "ok" : null,
            "the reference in the Username box", 5);
        InsertReference("Router", field: null, into: null); // Defaults: the password, into Password.
        Shot("kp-05-references-inserted");
        FindName("Save", ControlType.Button, "the Save button").AsButton().Invoke();
        // The detail view shows the values.
        FindName("admin", ControlType.Text, "the referenced user name");
        FindName("Show Password", ControlType.Button, "the reveal button").AsButton().Invoke();
        FindName("r0uter!", ControlType.Text, "the referenced password");
        Shot("kp-06-references-resolved");

        // Delete the router: to the recycle bin first, which keeps the references working.
        SelectRow("Router");
        OpenMenu(FindName("More actions", ControlType.Button, "the More actions button"), "Delete").AsMenuItem().Invoke();
        Wait(() => ListNames().Contains("Router") ? null : "ok", "the router to leave the list");

        // For good, from the recycle bin: Passw0rd names the entry that refers to it.
        Navigate("Recycle bin", () => MainWindow!.FindFirstDescendant(Cf.ByName("Empty recycle bin").And(Cf.ByControlType(ControlType.Button))));
        SelectRow("Router");
        OpenMenu(FindName("More actions", ControlType.Button, "the More actions button"), "Delete").AsMenuItem().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Replace and delete").And(cf.ByControlType(ControlType.Button))), "the references prompt");
        Assert.NotNull(Wait(() => window.FindAllDescendants(cf.ByControlType(ControlType.Text))
            .FirstOrDefault(t => Name(t).Contains("\"Guest Wi-Fi\" refers to its fields", StringComparison.Ordinal)), "the referring entry's name"));
        Shot("kp-07-replace-prompt");
        Find("PrimaryButton", "the Replace and delete button").AsButton().Invoke();
        Wait(() => ListNames().Count == 0 ? "ok" : null, "an empty recycle bin");

        // The guest login now holds the values themselves.
        Navigate("All items", () => ListNames().Contains("Guest Wi-Fi") ? "ok" : null);
        SelectRow("Guest Wi-Fi");
        FindName("admin", ControlType.Text, "the replaced user name");
        FindName("Edit", ControlType.Button, "the Edit button").AsButton().Invoke();
        username = Wait(() => window.FindFirstDescendant(cf.ByName("Username").And(cf.ByControlType(ControlType.Edit))), "the username box");
        Assert.Equal("admin", username.Patterns.Value.Pattern.Value.Value);
        Shot("kp-08-replaced");
        FindName("Cancel", ControlType.Button, "the editor's Cancel button").AsButton().Invoke();

        // Settings › Items: the notice can be turned off.
        Navigate("Settings", () => MainWindow!.FindFirstDescendant(Cf.ByAutomationId("ExpiryNoticeBox")));
        var notice = Find("ExpiryNoticeBox", "the expiry notice setting").AsComboBox();
        Assert.Equal("Or within 3 days", Name(notice.SelectedItem));
        Shot("kp-09-settings");
    }

    /// <summary>Picks a menu item until <paramref name="arrived"/> finds its page: a pick made while
    /// the shell rebuilds its menu (after a save) is dropped.</summary>
    private void Navigate(string menuItem, Func<object> arrived)
    {
        for (var attempt = 0; ; attempt++)
        {
            Select(FindName(menuItem, ControlType.ListItem, $"the {menuItem} menu item"));
            if (Retry.WhileNull(arrived, TimeSpan.FromSeconds(3), TimeSpan.FromMilliseconds(200)).Result is not null)
                return;
            if (attempt == 2)
            {
                Wait(arrived, $"the {menuItem} page", 1);
                return;
            }
        }
    }

    /// <summary>The insert-reference dialog: picks <paramref name="entry"/>, optionally a field
    /// and a target (null keeps the dialog's choice), and inserts.</summary>
    private void InsertReference(string entry, string field, string into)
    {
        var cf = Cf;
        FindName("Insert a field reference…", ControlType.Hyperlink, "the insert-reference link").Patterns.Invoke.Pattern.Invoke();
        var entries = Wait(() => MainWindow!.FindFirstDescendant(cf.ByName("Entries").And(cf.ByControlType(ControlType.List))), "the reference dialog");
        var row = Wait(() => entries.FindAllChildren().FirstOrDefault(i => Name(i).StartsWith(entry, StringComparison.Ordinal)), $"\"{entry}\" in the entry list");
        row.Patterns.SelectionItem.Pattern.Select();
        if (field is not null)
            Choose("Field to show", field);
        if (into is not null)
            Choose("Put it in", into);
        Shot("kp-ref-dialog-" + (field ?? "default"));
        Find("PrimaryButton", "the Insert button").AsButton().Invoke();
        Wait(() => MainWindow!.FindFirstDescendant(cf.ByName("Entries").And(cf.ByControlType(ControlType.List))) is null ? "ok" : null, "the dialog to close");
        Thread.Sleep(300); // The insert runs after the dialog has gone.
    }

    /// <summary>Selects <paramref name="value"/> in the combo box named <paramref name="box"/>.</summary>
    private void Choose(string box, string value)
    {
        var combo = FindName(box, ControlType.ComboBox, $"the \"{box}\" box").AsComboBox();
        var item = combo.Items.FirstOrDefault(i => Name(i) == value);
        if (item is null)
        {
            combo.Expand();
            item = Wait(() => combo.Items.FirstOrDefault(i => Name(i) == value), $"\"{value}\" in \"{box}\"");
        }
        item.Patterns.SelectionItem.Pattern.Select();
        if (combo.Patterns.ExpandCollapse.IsSupported && combo.ExpandCollapseState == ExpandCollapseState.Expanded)
            combo.Collapse();
        Wait(() => combo.SelectedItem is { } s && Name(s) == value ? "ok" : null, $"\"{value}\" chosen in \"{box}\"", 5);
    }

    private string SearchText()
    {
        var box = MainWindow!.FindFirstDescendant(Cf.ByName("Search items"));
        if (box is null)
            return null;
        var edit = box.Patterns.Value.IsSupported ? box : box.FindFirstDescendant(Cf.ByControlType(ControlType.Edit));
        return edit?.Patterns.Value.Pattern.Value.Value;
    }

    private void Search(string text)
    {
        var box = MainWindow!.FindFirstDescendant(Cf.ByName("Search items"));
        var edit = box.Patterns.Value.IsSupported ? box : box.FindFirstDescendant(Cf.ByControlType(ControlType.Edit));
        edit.Patterns.Value.Pattern.SetValue(text);
    }

    /// <summary>The names shown in the item list.</summary>
    private List<string> ListNames()
    {
        var list = MainWindow!.FindFirstDescendant(Cf.ByAutomationId("List"));
        if (list is null)
            return [];
        return list.FindAllChildren(Cf.ByControlType(ControlType.ListItem))
            .Select(i => i.FindFirstDescendant(Cf.ByControlType(ControlType.Text)))
            .Select(Name)
            .ToList();
    }

    private void SelectRow(string name)
    {
        var row = Wait(() => MainWindow!.FindFirstDescendant(Cf.ByAutomationId("List"))?
            .FindAllChildren(Cf.ByControlType(ControlType.ListItem))
            .FirstOrDefault(i => Name(i.FindFirstDescendant(Cf.ByControlType(ControlType.Text))) == name), $"the \"{name}\" row");
        row.Patterns.SelectionItem.Pattern.Select();
        // The detail pane shows the item as its heading.
        Wait(() => MainWindow!.FindAllDescendants(Cf.ByName(name).And(Cf.ByControlType(ControlType.Text))).Length > 1 ? "ok" : null, $"the \"{name}\" detail view");
    }

    private static string Name(AutomationElement e)
    {
        if (e is null)
            return "";
        try
        {
            return e.Name ?? "";
        }
        catch (Exception)
        {
            return "";
        }
    }
}
