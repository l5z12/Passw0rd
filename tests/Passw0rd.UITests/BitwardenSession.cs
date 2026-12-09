// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using System.Diagnostics;
using FlaUI.Core.AutomationElements;

namespace Passw0rd.UITests;

/// <summary>
/// UI tests against a local test server (see tests/e2e/docker-compose.yml): a seeded account and
/// the login through the app. Skipped unless PASSW0RD_E2E_SERVER is set, e.g. http://localhost:18080.
/// </summary>
public abstract class BitwardenSession : AppSession
{
    protected const string MasterPassword = "ui test master password 12";

    protected static string Server => Environment.GetEnvironmentVariable("PASSW0RD_E2E_SERVER");

    protected static void SkipWithoutServer() =>
        Assert.SkipUnless(!string.IsNullOrEmpty(Server), "Set PASSW0RD_E2E_SERVER to a local test server.");

    /// <summary>Registers an account with one item, using the core's Rust test helper.</summary>
    protected static void SeedAccount(string server, string email, bool policies = false)
    {
        var core = Path.Combine(RepoRoot(), "core");
        string[] extra = policies ? ["policies"] : [];
        var start = new ProcessStartInfo("cargo", ["run", "--quiet", "-p", "passw0rd-bitwarden", "--example", "seed_account", "--", server, email, MasterPassword, .. extra])
        {
            WorkingDirectory = core,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(start)!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        // Self-hosted Bitwarden without a license cannot create the policy organization.
        Assert.SkipWhen(policies && output.Contains("not self hosted", StringComparison.OrdinalIgnoreCase), "The server cannot create organizations.");
        Assert.True(p.ExitCode == 0, "Seeding the test account failed: " + output);
    }

    /// <summary>Starts the "other device" test helper (login with device); see core/crates/passw0rd-bitwarden/examples/other_device.rs.</summary>
    protected static Process OtherDevice(params string[] args)
    {
        var start = new ProcessStartInfo("cargo", ["run", "--quiet", "-p", "passw0rd-bitwarden", "--example", "other_device", "--", .. args])
        {
            WorkingDirectory = Path.Combine(RepoRoot(), "core"),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        return Process.Start(start)!;
    }

    /// <summary>Seeds an account, starts the app and logs in through the login page.</summary>
    protected (Window Window, string Email, string DataDir) LogInToSeededAccount(string server, string shotPrefix, string settings = """{ "AutoLockMinutes": 0, "ClipboardClearSeconds": 0 }""", bool policies = false)
    {
        var email = $"ui-{Guid.NewGuid():N}@example.com";
        SeedAccount(server, email, policies);
        var dataDir = Path.Combine(Root, "app-data");
        Directory.CreateDirectory(dataDir);
        File.WriteAllText(Path.Combine(dataDir, "settings.json"), settings);
        var window = Launch(dataDir);

        // Welcome → Bitwarden login.
        Find("BitwardenButton", "the welcome page").AsButton().Invoke();
        var serverBox = Find("ServerBox", "the login page").AsComboBox();
        serverBox.Select(2); // Self-hosted (selection pattern, no mouse)
        serverBox.Collapse();
        Find("ServerUrl", "the server URL box").Patterns.Value.Pattern.SetValue(server);
        Find("EmailBox", "the e-mail box").Patterns.Value.Pattern.SetValue(email);
        Find("Password", "the master password box").Patterns.Value.Pattern.SetValue(MasterPassword);
        Shot(shotPrefix + "-01-login");
        // Set again right before submitting: keys typed into this window meanwhile would add to it.
        Find("Password", "the master password box").Patterns.Value.Pattern.SetValue(MasterPassword);
        Find("LoginButton", "the login button").AsButton().Invoke();

        // Shell with the server's item.
        Find("Nav", "the vault shell", 60);
        Wait(() => window.FindFirstDescendant(Cf.ByName("Seeded login")), "the item from the server", 30);
        return (window, email, dataDir);
    }
}
