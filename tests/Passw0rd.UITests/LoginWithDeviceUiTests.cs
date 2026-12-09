// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using System.Diagnostics;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;

namespace Passw0rd.UITests;

/// <summary>
/// Login with device, both ways: the app asks and another device (the core's test helper)
/// approves; another device asks and the app approves. Needs PASSW0RD_E2E_SERVER.
/// </summary>
[Trait("Category", "UI")]
[Collection("App")]
public sealed class LoginWithDeviceUiTests : BitwardenSession
{
    [Fact]
    public void Log_in_with_another_devices_approval()
    {
        SkipWithoutServer();
        Run(() => Requesting(Server));
    }

    [Fact]
    public void Approve_another_devices_login()
    {
        SkipWithoutServer();
        Run(() => Approving(Server));
    }

    private void Requesting(string server)
    {
        // The app has logged in before, so the server accepts its requests.
        var (window, email, _) = LogInToSeededAccount(server, "lwd");
        Select(FindName("Account", ControlType.ListItem, "the account entry"));
        FindName("Log out…", ControlType.Button, "the log out button").AsButton().Invoke();
        FindName("Log out", ControlType.Button, "the confirmation").AsButton().Invoke();

        Find("BitwardenButton", "the welcome page after logging out", 30).AsButton().Invoke();
        var serverBox = Find("ServerBox", "the login page").AsComboBox();
        serverBox.Select(2);
        serverBox.Collapse();
        Find("ServerUrl", "the server URL box").Patterns.Value.Pattern.SetValue(server);
        Find("EmailBox", "the e-mail box").Patterns.Value.Pattern.SetValue(email);
        Find("DeviceLoginButton", "the log in with device button").AsButton().Invoke();

        var phrase = Wait(() => Find("ApprovalFingerprint", "the fingerprint phrase", 30).Name is { Length: > 0 } p ? p : null, "the fingerprint phrase");
        Assert.Equal(5, phrase.Split('-').Length);
        Shot("lwd-02-waiting");

        // Another device approves the request with this phrase.
        using var other = OtherDevice("approve", server, email, MasterPassword, phrase);
        var stderr = other.StandardError.ReadToEndAsync();
        Assert.True(other.WaitForExit(TimeSpan.FromSeconds(120)), "the approving device did not finish");
        Assert.True(other.ExitCode == 0, "approving failed: " + stderr.Result);

        // Logged in without the master password.
        Wait(() => window.FindFirstDescendant(Cf.ByName("Seeded login")), "the vault after approval", 30);
        Shot("lwd-03-approved");
    }

    private void Approving(string server)
    {
        var (window, email, _) = LogInToSeededAccount(server, "lwa",
            """{ "AutoLockMinutes": 0, "ClipboardClearSeconds": 0, "ApproveLoginRequests": true }""");

        // Another device asks; it prints the phrase it shows.
        using var other = OtherDevice("request", server, email, MasterPassword);
        var stderr = new System.Text.StringBuilder();
        other.ErrorDataReceived += (_, e) => stderr.AppendLine(e.Data);
        other.BeginErrorReadLine();
        var line = Task.Run(() =>
        {
            while (other.StandardOutput.ReadLine() is { } l)
            {
                if (l.StartsWith("fingerprint: ", StringComparison.Ordinal))
                    return l["fingerprint: ".Length..];
            }
            return null;
        });
        Assert.True(line.Wait(TimeSpan.FromSeconds(120)) && line.Result is not null, "the other device did not ask: " + stderr);
        var phrase = line.Result;

        // The request arrives live; the dialog shows the same phrase.
        Assert.Equal(phrase, Find("LoginRequestFingerprint", "the login request dialog", 45).Name);
        Shot("lwa-02-request");
        FindName("Approve", ControlType.Button, "the approve button").AsButton().Invoke();

        Assert.True(other.WaitForExit(TimeSpan.FromSeconds(60)), "the other device did not finish");
        Assert.True(other.ExitCode == 0, "the other device was not let in: " + stderr);
        Wait(() => window.FindFirstDescendant(Cf.ByName("Seeded login")), "the vault after approving");
        Shot("lwa-03-done");
    }
}
