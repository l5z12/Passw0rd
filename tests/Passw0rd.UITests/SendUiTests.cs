// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.Tools;

namespace Passw0rd.UITests;

/// <summary>
/// Bitwarden Send through the app: create a password-protected text Send, copy its link, open the
/// link the way a recipient does, delete it. Needs PASSW0RD_E2E_SERVER.
/// </summary>
[Trait("Category", "UI")]
[Collection("App")]
public sealed class SendUiTests : BitwardenSession
{
    private const string SendText = "ui-send-secret-text";
    private const string SendPassword = "ui send password";

    [Fact]
    public void Create_open_and_delete_a_send()
    {
        SkipWithoutServer();
        // The link is copied to the clipboard; put the user's text back afterwards.
        var previous = TextClipboard.Read();
        try
        {
            Run(() => Scenario(Server));
        }
        finally
        {
            TextClipboard.Write(previous);
        }
    }

    private void Scenario(string server)
    {
        var (window, _, _) = LogInToSeededAccount(server, "send");
        var cf = Cf;

        Select(FindName("Send", ControlType.ListItem, "the Send entry"));
        Wait(() => window.FindFirstDescendant(cf.ByName("No Sends yet. A Send shares text or a file through a link that expires.")), "the empty Send list");
        Shot("send-02-empty");

        // A new text Send with a password.
        OpenMenu(Find("NewButton", "the New button"), "Text").AsMenuItem().Invoke();
        Find("NameBox", "the Send editor").Patterns.Value.Pattern.SetValue("UI Send");
        Find("SendTextBox", "the text box").Patterns.Value.Pattern.SetValue(SendText);
        Find("PasswordBox", "the password box").Patterns.Value.Pattern.SetValue(SendPassword);
        Shot("send-03-editor");
        TextClipboard.Write("");
        Find("SaveButton", "the save button").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Send created; its link is on the clipboard")), "the created Send", 30);
        var link = Retry.WhileNull(() => TextClipboard.Read() is { Length: > 0 } t ? t : null, TimeSpan.FromSeconds(5)).Result;
        Assert.StartsWith(server.TrimEnd('/') + "/#/send/", link);
        Wait(() => window.FindFirstDescendant(cf.ByName("Recipients need a password")), "the Send detail");
        Assert.Equal(SendText, Find("SendText", "the Send text").Name);
        Shot("send-04-detail");

        // Open the link like a recipient: the password is asked for, then the text shows.
        FindName("Open a Send link", ControlType.Button, "the open link button").AsButton().Invoke();
        Find("SendLinkBox", "the open link dialog").Patterns.Value.Pattern.SetValue(link);
        FindName("Open", ControlType.Button, "the Open button").AsButton().Invoke();
        Find("SendPassword", "the Send password box", 30).Patterns.Value.Pattern.SetValue(SendPassword);
        Shot("send-05-password");
        FindName("Open", ControlType.Button, "the Open button").AsButton().Invoke();
        Assert.Equal("UI Send", Find("ReceivedName", "the received Send", 30).Name);
        Assert.Equal(SendText, Find("ReceivedText", "the received text").Name);
        Shot("send-06-received");
        // By its template part: a "Close" name also matches the window's own close button.
        Find("CloseButton", "the dialog's Close button").AsButton().Invoke();

        // Opening it counted as an access.
        Select(FindName("Generator", ControlType.ListItem, "the Generator entry"));
        Select(FindName("Send", ControlType.ListItem, "the Send entry"));
        var row = Wait(() => window.FindFirstDescendant(cf.ByName("UI Send").And(cf.ByControlType(ControlType.ListItem))), "the Send in the list");
        Select(row);
        Wait(() => Find("SendAccessCount", "the access count").Name == "1 (no limit)" ? "ok" : null, "one access", 30);

        // Delete.
        OpenMenu(FindName("More actions", ControlType.Button, "the More button"), "Delete").AsMenuItem().Invoke();
        FindName("Delete", ControlType.Button, "the confirmation").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("No Sends yet. A Send shares text or a file through a link that expires.")), "the empty list after deleting", 30);
        Shot("send-07-deleted");
    }
}
