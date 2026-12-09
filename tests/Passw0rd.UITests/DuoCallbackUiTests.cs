// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using System.Diagnostics;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using Microsoft.Win32;

namespace Passw0rd.UITests;

/// <summary>
/// Duo two-step login ends with the browser opening bitwarden://duo-callback. Windows starts a
/// second Passw0rd with the link, which hands it to the running one. No server is needed: with no
/// login waiting for Duo, the running app says so.
/// </summary>
[Trait("Category", "UI")]
[Collection("App")]
public sealed class DuoCallbackUiTests : AppSession
{
    private const string CommandKey = @"Software\Classes\bitwarden\shell\open\command";

    private static string RegisteredCommand()
    {
        using var key = Registry.CurrentUser.OpenSubKey(CommandKey);
        return key?.GetValue(null) as string;
    }

    [Fact]
    public void A_duo_link_reaches_the_running_app()
    {
        // Never send the link to another app (Bitwarden's own desktop app registers it too).
        using (var existing = Registry.ClassesRoot.OpenSubKey("bitwarden"))
            Assert.SkipWhen(existing is not null && RegisteredCommand()?.Contains(AppExe(), StringComparison.OrdinalIgnoreCase) != true, "Another app handles bitwarden:// links.");
        Run(Scenario);
    }

    private void Scenario()
    {
        var dataDir = Path.Combine(Root, "app-data");
        Directory.CreateDirectory(dataDir);
        Launch(dataDir);

        // The login page registers the link type (unpackaged builds have no manifest).
        Find("BitwardenButton", "the welcome page").AsButton().Invoke();
        Find("ServerBox", "the login page");
        var command = Wait(RegisteredCommand, "the bitwarden:// registration", 10);
        Assert.Contains(AppExe(), command, StringComparison.OrdinalIgnoreCase);

        // What the browser does once Duo approves: Windows opens the link with the registered app.
        using (Process.Start(new ProcessStartInfo("bitwarden://duo-callback?code=ui-test-code&state=ui-test-state") { UseShellExecute = true }))
        {
        }

        // The notice shows in the first instance's window, so the second one handed the link over.
        Wait(() => MainWindow!.FindFirstDescendant(Cf.ByControlType(ControlType.Text).And(Cf.ByName("Passw0rd received a Duo approval, but no login is waiting for one. Log in again."))), "the Duo notice");
        Shot("duo-01-notice");
        FindName("OK", ControlType.Button, "the notice's OK button").AsButton().Invoke();

        // Closing the app removes the registration.
        App!.Close();
        for (var i = 0; i < 50 && !App.HasExited; i++)
            Thread.Sleep(100);
        Assert.True(App.HasExited, "the app did not exit");
        using var scheme = Registry.CurrentUser.OpenSubKey(@"Software\Classes\bitwarden");
        Assert.Null(scheme);
    }
}
