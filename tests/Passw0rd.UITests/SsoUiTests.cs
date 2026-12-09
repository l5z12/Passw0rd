// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using System.Net;
using System.Text.Json;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;

namespace Passw0rd.UITests;

/// <summary>
/// Single sign-on and log in with passkey on the login page. Needs PASSW0RD_E2E_SERVER; SSO also
/// needs the server's SSO set up with the mock identity provider of tests/e2e (Vaultwarden there).
/// The app never opens a browser here: it writes the page to a file (PASSW0RD_UITEST_BROWSER) and
/// the test plays the browser.
/// </summary>
[Trait("Category", "UI")]
[Collection("App")]
public sealed class SsoUiTests : BitwardenSession
{
    /// <summary>The mock identity provider (Vaultwarden reaches it as oidc:8080).</summary>
    private static string Oidc => Environment.GetEnvironmentVariable("PASSW0RD_E2E_OIDC") is { Length: > 0 } o ? o : "http://localhost:18090";

    [Fact]
    public void Single_sign_on_sets_then_unlocks_with_a_master_password()
    {
        SkipWithoutServer();
        Run(() => SingleSignOn(Server));
    }

    [Fact]
    public async Task Passkey_login_on_a_server_without_it()
    {
        SkipWithoutServer();
        // A server with passkey login would bring up the Windows passkey prompt: not here.
        using (var http = new HttpClient())
        {
            using var r = await http.GetAsync(Server.TrimEnd('/') + "/identity/accounts/webauthn/assertion-options", TestContext.Current.CancellationToken);
            Assert.SkipUnless(r.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed, "The server supports passkey login (that needs the Windows prompt).");
        }
        Run(() =>
        {
            var dataDir = Path.Combine(Root, "app-data");
            Directory.CreateDirectory(dataDir);
            Launch(dataDir);
            OpenLoginPage(Server, "");
            Find("PasskeyLoginButton", "the passkey login button").AsButton().Invoke();
            Wait(() => VisibleError() is { } e && e.Contains("passkey", StringComparison.OrdinalIgnoreCase) ? e : null, "the not-supported message");
            Shot("passkey-01-unsupported");
        });
    }

    private void OpenLoginPage(string server, string email)
    {
        Find("BitwardenButton", "the welcome page", 30).AsButton().Invoke();
        var serverBox = Find("ServerBox", "the login page").AsComboBox();
        serverBox.Select(2); // Self-hosted
        serverBox.Collapse();
        Find("ServerUrl", "the server URL box").Patterns.Value.Pattern.SetValue(server);
        Find("EmailBox", "the e-mail box").Patterns.Value.Pattern.SetValue(email);
    }

    /// <summary>The message of the login page's error bar, if it is showing.</summary>
    private string VisibleError()
    {
        var bar = MainWindow!.FindFirstDescendant(Cf.ByAutomationId("Error"));
        if (bar is null)
            return null;
        // Some parts of the bar have no name at all (reading it throws).
        var texts = bar.FindAllDescendants(Cf.ByControlType(ControlType.Text))
            .Select(t => { try { return t.Name; } catch (Exception) { return null; } })
            .Where(n => !string.IsNullOrWhiteSpace(n));
        var message = string.Join(" ", texts);
        return message.Length > 0 ? message : null;
    }

    /// <summary>The pages the app opened "in the browser" so far; null while the app is writing.</summary>
    private static string[] BrowserPages(string file)
    {
        try
        {
            var text = File.ReadAllText(file);
            return text.EndsWith('\n') ? text.Split('\n', StringSplitOptions.RemoveEmptyEntries) : null;
        }
        catch (FileNotFoundException)
        {
            return [];
        }
        catch (IOException)
        {
            return null; // Being written.
        }
    }

    /// <summary>Starts SSO on the login page; returns the identity provider page the app would
    /// open. Skips the test when the server answers with an error (no SSO set up).</summary>
    private string StartSso(string server, string email, string browserFile)
    {
        var before = Wait(() => BrowserPages(browserFile), "the browser file").Length;
        OpenLoginPage(server, email);
        Find("SsoButton", "the single sign-on button").AsButton().Invoke();
        Find("SsoIdentifierBox", "the SSO identifier box").Patterns.Value.Pattern.SetValue("");
        Shot("sso-01-identifier");
        Find("SsoContinueButton", "the continue button").AsButton().Invoke();
        string url = null;
        string error = null;
        Wait(() =>
        {
            if (BrowserPages(browserFile) is { } pages && pages.Length > before)
                return url = pages[^1];
            return error = VisibleError();
        }, "the identity provider page", 30);
        if (url is null)
            Assert.Skip("The server has no single sign-on set up: " + error);
        FindName("Waiting for you to finish in your browser…", ControlType.Text, "the waiting message");
        return url;
    }

    private static Uri Location(HttpResponseMessage r, string what)
    {
        Assert.True((int)r.StatusCode is >= 300 and < 400, $"{what}: expected a redirect, got {(int)r.StatusCode}");
        return new Uri(r.RequestMessage!.RequestUri!, r.Headers.Location!);
    }

    /// <summary>Plays the browser: the identity server sends it to the identity provider, which
    /// signs in as <paramref name="email"/> and sends it back to the app's loopback address.</summary>
    private static void PlayBrowser(string url, string email)
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
        using var http = new HttpClient(handler);
        var r = http.GetAsync(url).Result;
        // Vaultwarden binds the flow to the browser with a cookie.
        var cookies = r.Headers.TryGetValues("Set-Cookie", out var set) ? set.Select(c => c.Split(';')[0]).ToList() : [];
        var idp = Location(r, "the identity server").ToString().Replace("http://oidc:8080", Oidc, StringComparison.Ordinal);
        var claims = JsonSerializer.Serialize(new Dictionary<string, object> { ["email"] = email, ["email_verified"] = true, ["name"] = "SSO Tester" });
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["username"] = email, ["claims"] = claims });
        r = http.PostAsync(idp, form).Result;
        var back = Location(r, "the identity provider");
        using var withCookies = new HttpRequestMessage(HttpMethod.Get, back);
        withCookies.Headers.Add("Cookie", string.Join("; ", cookies));
        r = http.SendAsync(withCookies).Result;
        var callback = Location(r, "the identity server's sign-in");
        Assert.Equal("localhost", callback.Host);
        var page = http.GetAsync(callback).Result;
        Assert.True(page.IsSuccessStatusCode, "the app's callback answered " + (int)page.StatusCode);
        Assert.Contains("You're logged in", page.Content.ReadAsStringAsync().Result, StringComparison.Ordinal);
    }

    private void LogOut()
    {
        Select(FindName("Account", ControlType.ListItem, "the account entry"));
        FindName("Log out…", ControlType.Button, "the log out button").AsButton().Invoke();
        FindName("Log out", ControlType.Button, "the confirmation").AsButton().Invoke();
    }

    private void SingleSignOn(string server)
    {
        // SSO creates the account (Vaultwarden matches it by e-mail).
        var email = $"sso-{Guid.NewGuid():N}@example.com";
        var dataDir = Path.Combine(Root, "app-data");
        Directory.CreateDirectory(dataDir);
        File.WriteAllText(Path.Combine(dataDir, "settings.json"), """{ "AutoLockMinutes": 0, "ClipboardClearSeconds": 0 }""");
        var browserFile = Path.Combine(Root, "browser.txt");
        var window = Launch(dataDir, new Dictionary<string, string> { ["PASSW0RD_UITEST_BROWSER"] = browserFile });

        // A new member: the browser signs in, then the app asks for a master password.
        var url = StartSso(server, email, browserFile);
        Assert.Contains("client_id=desktop", url, StringComparison.Ordinal);
        Shot("sso-02-waiting");
        PlayBrowser(url, email);
        var policy = Find("PolicyText", "the set password page", 60);
        Assert.Contains("at least 12 characters", policy.Name, StringComparison.Ordinal);
        Shot("sso-03-set-password");

        // Too short: the core refuses, the page stays.
        Find("NewPassword", "the new password box").Patterns.Value.Pattern.SetValue("too short");
        Find("ConfirmPassword", "the confirm box").Patterns.Value.Pattern.SetValue("too short");
        Find("SetPasswordButton", "the set password button").AsButton().Invoke();
        Wait(() => VisibleError() is { Length: > 0 } e ? e : null, "the password rule message");
        Shot("sso-04-too-short");

        // Different confirmation: caught by the page.
        Find("NewPassword", "the new password box").Patterns.Value.Pattern.SetValue(MasterPassword);
        Find("ConfirmPassword", "the confirm box").Patterns.Value.Pattern.SetValue(MasterPassword + "x");
        Find("SetPasswordButton", "the set password button").AsButton().Invoke();
        Wait(() => VisibleError() is { } e && e.Contains("don't match", StringComparison.Ordinal) ? e : null, "the mismatch message");

        Find("NewPassword", "the new password box").Patterns.Value.Pattern.SetValue(MasterPassword);
        Find("ConfirmPassword", "the confirm box").Patterns.Value.Pattern.SetValue(MasterPassword);
        Find("HintBox", "the hint box").Patterns.Value.Pattern.SetValue("the ui test one");
        Find("SetPasswordButton", "the set password button").AsButton().Invoke();
        Find("Nav", "the vault after setting the password", 60);
        Wait(() => window.FindFirstDescendant(Cf.ByName("Account").And(Cf.ByControlType(ControlType.ListItem))), "the account's menu", 30);
        Shot("sso-05-vault");

        // Logged out, SSO again: the account has a master password now, which unlocks it.
        LogOut();
        url = StartSso(server, email, browserFile);
        PlayBrowser(url, email);
        var secret = Find("Secret", "the unlock page after SSO", 60);
        Shot("sso-06-unlock");
        secret.Patterns.Value.Pattern.SetValue(MasterPassword);
        Find("UnlockButton", "the unlock button").AsButton().Invoke();
        Find("Nav", "the vault after unlocking", 60);
        Wait(() => window.FindFirstDescendant(Cf.ByName("Account").And(Cf.ByControlType(ControlType.ListItem))), "the account's menu after unlocking", 30);
        Shot("sso-07-unlocked");
        LogOut();
        Find("BitwardenButton", "the welcome page after logging out", 30);
    }
}
