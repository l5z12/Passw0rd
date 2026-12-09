// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;

namespace Passw0rd.UITests;

/// <summary>
/// Logs in to a local test server through the app (see tests/e2e/docker-compose.yml). Skipped
/// unless PASSW0RD_E2E_SERVER is set, e.g. http://localhost:18080.
/// </summary>
[Trait("Category", "UI")]
// One collection: the app is single-instance, so UI tests must not run at the same time.
[Collection("App")]
public sealed class BitwardenUiTests : BitwardenSession
{
    [Fact]
    public void Login_sync_edit_lock_and_log_out()
    {
        SkipWithoutServer();
        Run(() => Scenario(Server));
    }

    private void Scenario(string server)
    {
        var (window, _, dataDir) = LogInToSeededAccount(server, "bw");
        var cf = Cf;
        Wait(() => window.FindFirstDescendant(cf.ByName("Account").And(cf.ByControlType(ControlType.ListItem))), "the account's menu");
        Shot("bw-02-vault");

        // Open the item; copy/reveal work against the decrypted server data.
        Select(window.FindFirstDescendant(cf.ByName("Seeded login")).Parent ?? window.FindFirstDescendant(cf.ByName("Seeded login")));
        Wait(() => window.FindFirstDescendant(cf.ByName("Show Password")), "the item detail").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Seeded-Pa55word")), "the revealed password");
        Shot("bw-03-detail");

        // New login, saved to the server.
        OpenMenu(Find("NewButton", "the New button"), "Login").AsMenuItem().Invoke();
        Find("NameBox", "the editor").Patterns.Value.Pattern.SetValue("Made in the UI");
        FindName("Username", ControlType.Edit, "the username box").Patterns.Value.Pattern.SetValue("ui@example.com");
        FindName("Password", ControlType.Edit, "the password box").Patterns.Value.Pattern.SetValue("Ui-Made-Pa55");
        FindName("Save", ControlType.Button, "the save button").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Copy Password")), "the saved item", 30);
        Wait(() => window.FindFirstDescendant(cf.ByName("Made in the UI")), "the new item in the list");
        Shot("bw-04-saved");

        // The account's page (the vault menu's Account entry) with its fingerprint phrase.
        Select(FindName("Account", ControlType.ListItem, "the account entry"));
        Wait(() => window.FindFirstDescendant(cf.ByName("Fingerprint phrase")), "the account settings");
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("AccountFingerprint")) is { } f && f.Name.Split('-').Length == 5 ? f : null, "the fingerprint phrase");
        Shot("bw-05-settings");

        // Lock, then unlock with the master password (offline-capable cache).
        window.FindFirstDescendant(cf.ByName("Lock")).AsButton().Invoke();
        var secret = Find("Secret", "the unlock page");
        Wait(() => window.FindFirstDescendant(cf.ByName($"Bitwarden · {new Uri(server).Authority}")), "the account on the unlock page");
        Shot("bw-06-locked");
        secret.Patterns.Value.Pattern.SetValue(MasterPassword);
        Find("UnlockButton", "the unlock button").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Made in the UI")), "the vault after unlocking", 30);

        // Log out from the account's page: back to the welcome page.
        Select(FindName("Account", ControlType.ListItem, "the account entry"));
        FindName("Log out…", ControlType.Button, "the log out button").AsButton().Invoke();
        FindName("Log out", ControlType.Button, "the confirmation").AsButton().Invoke();
        Find("BitwardenButton", "the welcome page after logging out", 30);
        Shot("bw-07-logged-out");
        Assert.Empty(Directory.GetFiles(Path.Combine(dataDir, "bitwarden", "accounts")));
    }
}
