// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;

namespace Passw0rd.UITests;

/// <summary>
/// Organization policies in the app: the account owns an organization with a password generator
/// policy (40 characters), "remove unlock with PIN" and "restricted item types" (cards). Needs
/// PASSW0RD_E2E_SERVER pointing at a server that allows organizations (Vaultwarden).
/// </summary>
[Trait("Category", "UI")]
[Collection("App")]
public sealed class PolicyUiTests : BitwardenSession
{
    [Fact]
    public void Policies_shape_the_generator_settings_and_new_items()
    {
        SkipWithoutServer();
        Run(() => Scenario(Server));
    }

    private void Scenario(string server)
    {
        var (window, _, _) = LogInToSeededAccount(server, "pol", policies: true);

        // Generator: the policy's minimum length, and a notice.
        Select(FindName("Generator", ControlType.ListItem, "the Generator entry"));
        Wait(() => FindPolicyNotice(window), "the policy notice");
        var value = Wait(() => Find("GeneratedValue", "the generated value").Name is { Length: >= 40 } v ? v : null, "a 40-character password");
        Assert.True(value.Length >= 40, value);
        Assert.Contains(value, char.IsAsciiDigit);
        Shot("pol-02-generator");

        // The account's page: PIN unlock is off and locked.
        Select(FindName("Account", ControlType.ListItem, "the account entry"));
        var pin = Find("PinToggle", "the PIN toggle");
        Wait(() => window.FindFirstDescendant(Cf.ByName("Turned off by an organization policy of this account.")), "the PIN policy note");
        Assert.False(pin.IsEnabled);
        Shot("pol-03-settings");

        // New items and filters: no cards.
        Select(FindName("All items", ControlType.ListItem, "the All items entry"));
        // Type filters are inside the Types group: open it, so a missing Cards entry means the policy.
        var types = FindName("Types", ControlType.ListItem, "the Types group");
        if (types.Patterns.ExpandCollapse.Pattern.ExpandCollapseState.Value != ExpandCollapseState.Expanded)
            types.Patterns.ExpandCollapse.Pattern.Expand();
        FindName("Logins", ControlType.ListItem, "the Logins filter");
        Assert.Null(window.FindFirstDescendant(Cf.ByName("Cards").And(Cf.ByControlType(ControlType.ListItem))));
        var login = OpenMenu(Find("NewButton", "the New button"), "Login");
        Assert.Null(window.FindFirstDescendant(Cf.ByName("Card").And(Cf.ByControlType(ControlType.MenuItem))));
        Assert.NotNull(window.FindFirstDescendant(Cf.ByName("Identity").And(Cf.ByControlType(ControlType.MenuItem))));
        Shot("pol-04-new-menu");
        login.AsMenuItem().Invoke();
        FindName("Cancel", ControlType.Button, "the editor's Cancel button").AsButton().Invoke();
    }

    /// <summary>The generator's policy notice (an InfoBar message).</summary>
    private string FindPolicyNotice(Window window) =>
        window.FindAllDescendants(Cf.ByControlType(ControlType.Text))
            .Select(t => { try { return t.Name; } catch (Exception) { return null; } })
            .FirstOrDefault(n => n is not null && n.StartsWith("An organization policy of", StringComparison.Ordinal));
}
