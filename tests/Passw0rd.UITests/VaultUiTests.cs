// FlaUI lookups return nullable elements; a missing element fails the test with a NullReferenceException
// at the exact step, which is the desired outcome here.
#nullable disable warnings

using FlaUI.Core.AutomationElements;
using FlaUI.Core.Definitions;
using FlaUI.Core.Tools;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.UITests;

[Trait("Category", "UI")]
// One collection: the app is single-instance, so UI tests must not run at the same time.
[Collection("App")]
public sealed class VaultUiTests : AppSession
{
    private const string MasterPassword = "ui-test master password 1";
    private const string ItemPassword = "Ui-Test-Item-Pa55!";

    /// <summary>Creates a vault with one item through the core, outside the app.</summary>
    private static string CreateFixtureVault(string dir)
    {
        var path = Path.Combine(dir, "UiTest.pw0vault");
        using var core = CoreClient.Initialize(new InitConfig { DataDir = Path.Combine(dir, "fixture-core"), AppVersion = "uitest" });
        using var pw = new SecureInputBuffer();
        foreach (var c in MasterPassword)
            pw.Append(c);
        var created = core.CreateLocalVaultAsync(path, "UI test vault", pw).GetAwaiter().GetResult();
        core.SaveItemAsync(created.Vault.Id, new Item
        {
            Name = "Existing note",
            Notes = "Created by the UI test fixture.",
            SecureNote = new SecureNote(),
        }, keepBlankSecrets: false).GetAwaiter().GetResult();
        core.CloseVaultAsync(created.Vault.Id).GetAwaiter().GetResult();
        return path;
    }

    [Fact]
    public void Unlock_create_copy_reveal_and_lock() => Run(Scenario);

    private void Scenario()
    {
        var vaultPath = CreateFixtureVault(Root);
        var dataDir = Path.Combine(Root, "app-data");
        Directory.CreateDirectory(dataDir);
        File.WriteAllText(Path.Combine(dataDir, "settings.json"),
            $$"""{ "RecentVaults": [ {{System.Text.Json.JsonSerializer.Serialize(vaultPath)}} ], "LastVaultPath": {{System.Text.Json.JsonSerializer.Serialize(vaultPath)}}, "AutoLockMinutes": 0, "ClipboardClearSeconds": 0 }""");

        var window = Launch(dataDir);
        var cf = Cf;

        // Unlock page: the master password goes in through UI Automation's ValuePattern.
        var secret = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "the unlock box");
        Shot("01-unlock");
        // Set right before submitting: keys typed into this window meanwhile would add to it.
        secret.Patterns.Value.Pattern.SetValue(MasterPassword);
        window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).AsButton().Invoke();

        // Shell with the fixture item.
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Nav")), "the vault shell", 30);
        Wait(() => window.FindFirstDescendant(cf.ByName("Existing note")), "the fixture item");
        Shot("02-unlocked");

        // New login through the editor.
        OpenMenu(window.FindFirstDescendant(cf.ByAutomationId("NewButton")), "Login").AsMenuItem().Invoke();
        var name = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("NameBox")), "the name box");
        name.Patterns.Value.Pattern.SetValue("Example account");
        window.FindFirstDescendant(cf.ByName("Username").And(cf.ByControlType(ControlType.Edit))).Patterns.Value.Pattern.SetValue("alice@example.com");
        window.FindFirstDescendant(cf.ByName("Password").And(cf.ByControlType(ControlType.Edit))).Patterns.Value.Pattern.SetValue(ItemPassword);
        window.FindFirstDescendant(cf.ByName("Website").And(cf.ByControlType(ControlType.Edit))).Patterns.Value.Pattern.SetValue("example.com");
        Shot("03-editor");
        window.FindFirstDescendant(cf.ByName("Save").And(cf.ByControlType(ControlType.Button))).AsButton().Invoke();

        // Detail view of the saved item.
        var copy = Wait(() => window.FindFirstDescendant(cf.ByName("Copy Password")), "the saved item's detail view");
        Assert.NotNull(window.FindFirstDescendant(cf.ByName("https://example.com")));
        Shot("04-detail");

        // Copy: the core writes the clipboard directly.
        var previous = TextClipboard.Read();
        try
        {
            copy.AsButton().Invoke();
            var copied = Retry.WhileNull(() => TextClipboard.Read() == ItemPassword ? "ok" : null, TimeSpan.FromSeconds(5)).Result;
            Assert.Equal("ok", copied);
        }
        finally
        {
            TextClipboard.Write(previous);
        }

        // Reveal shows the value; it is masked otherwise.
        Assert.Null(window.FindFirstDescendant(cf.ByName(ItemPassword)));
        window.FindFirstDescendant(cf.ByName("Show Password")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName(ItemPassword)), "the revealed password");
        Shot("05-revealed");

        // Generator page renders and produces a value.
        var generator = window.FindFirstDescendant(cf.ByName("Generator").And(cf.ByControlType(ControlType.ListItem)));
        if (generator.Patterns.Invoke.IsSupported)
            generator.Patterns.Invoke.Pattern.Invoke();
        else
            generator.Patterns.SelectionItem.Pattern.Select();
        Wait(() => window.FindFirstDescendant(cf.ByName("Very strong · 123 bits")), "a generated password", 10);
        Shot("06-generator");

        // Settings and About render.
        Select(window.FindFirstDescendant(cf.ByName("Settings").And(cf.ByControlType(ControlType.ListItem))));
        Wait(() => window.FindFirstDescendant(cf.ByName("Lock when minimized")), "the settings page");
        Shot("07-settings");
        // About opens from Settings, and Back returns there.
        Wait(() => window.FindFirstDescendant(cf.ByName("About Passw0rd").And(cf.ByControlType(ControlType.Button))), "the About card").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("aws-lc-rs, RustCrypto argon2")), "the about page");
        Shot("08-about");
        Wait(() => window.FindFirstDescendant(cf.ByName("Back to Settings").And(cf.ByControlType(ControlType.Button))), "About's back button").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Lock when minimized")), "the settings page again");

        // Lock: back to the unlock page, revealed value gone.
        window.FindFirstDescendant(cf.ByName("Lock")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "the unlock page after locking");
        Assert.Null(window.FindFirstDescendant(cf.ByName(ItemPassword)));
        Shot("09-locked");

        // Auto-lock trigger: with "lock when minimized" on, minimizing locks the vault.
        window.FindFirstDescendant(cf.ByAutomationId("Secret")).Patterns.Value.Pattern.SetValue(MasterPassword);
        window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Nav")), "the vault shell after unlocking again", 30);
        Select(window.FindFirstDescendant(cf.ByName("Settings").And(cf.ByControlType(ControlType.ListItem))));
        var minimizeToggle = Wait(() => window.FindFirstDescendant(cf.ByName("Lock when minimized").And(cf.ByControlType(ControlType.Button))), "the minimize toggle");
        minimizeToggle.Patterns.Toggle.Pattern.Toggle();
        // The setting applies once its save (protected settings, signed when Hello is set up) is done.
        Thread.Sleep(1500);
        window.Patterns.Window.Pattern.SetWindowVisualState(WindowVisualState.Minimized);
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "auto-lock on minimize");
        // Not restored: restoring would activate the window and take the keyboard from the user.
    }

    [Fact]
    public void Prefer_windows_hello_settings_render_and_persist() => Run(PreferWindowsHelloScenario);

    private void PreferWindowsHelloScenario()
    {
        var vaultPath = CreateFixtureVault(Root);
        var dataDir = Path.Combine(Root, "app-data");
        var settingsPath = Path.Combine(dataDir, "settings.json");
        Directory.CreateDirectory(dataDir);
        var upperPath = vaultPath.ToUpperInvariant();
        File.WriteAllText(settingsPath,
            $$"""
            {
              "RecentVaults": [ {{System.Text.Json.JsonSerializer.Serialize(vaultPath)}} ],
              "LastVaultPath": {{System.Text.Json.JsonSerializer.Serialize(vaultPath)}},
              "AutoLockMinutes": 0,
              "ClipboardClearSeconds": 0,
              "VaultPreferWindowsHello": { {{System.Text.Json.JsonSerializer.Serialize(upperPath)}}: false }
            }
            """);

        var window = Launch(dataDir);
        var cf = Cf;

        var secret = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "the unlock box");
        secret.Patterns.Value.Pattern.SetValue(MasterPassword);
        window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Nav")), "the vault shell", 30);

        // Global default on Settings page starts On, persists Off, and toggles back On.
        Select(window.FindFirstDescendant(cf.ByName("Settings").And(cf.ByControlType(ControlType.ListItem))));
        var preferToggle = Wait(() => window.FindFirstDescendant(cf.ByName("Prefer Windows Hello over master password").And(cf.ByControlType(ControlType.Button))), "the prefer Windows Hello toggle");
        Assert.Equal(ToggleState.On, preferToggle.Patterns.Toggle.Pattern.ToggleState.Value);
        preferToggle.Patterns.Toggle.Pattern.Toggle();
        var persistedOff = Retry.WhileNull(() =>
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(settingsPath));
            return doc.RootElement.TryGetProperty("PreferWindowsHello", out var p) && !p.GetBoolean() ? "ok" : null;
        }, TimeSpan.FromSeconds(5), ignoreException: true).Result;
        Assert.Equal("ok", persistedOff);
        preferToggle.Patterns.Toggle.Pattern.Toggle();
        var persistedOn = Retry.WhileNull(() =>
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(settingsPath));
            return doc.RootElement.TryGetProperty("PreferWindowsHello", out var p) && p.GetBoolean() ? "ok" : null;
        }, TimeSpan.FromSeconds(5), ignoreException: true).Result;
        Assert.Equal("ok", persistedOn);

        // Vault settings page shows the per-vault override ("Master password") even while the global default is On.
        Select(window.FindFirstDescendant(cf.ByName("Vault settings").And(cf.ByControlType(ControlType.ListItem))));
        var expander = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("HelloExpander")), "the Windows Hello expander");
        var expandControl = Wait(() => expander.FindAllDescendants().FirstOrDefault(e => e.Patterns.ExpandCollapse.IsSupported), "the Windows Hello expander button");
        expandControl.Patterns.ExpandCollapse.Pattern.Expand();
        var preferBox = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("PreferHelloBox")), "the preferred unlock method combo box").AsComboBox();
        Assert.False(preferBox.IsEnabled);
        Assert.Equal("Master password", preferBox.SelectedItem?.Name);
    }

    [Fact]
    public void New_folder_option_in_login_folder_dropdown() => Run(NewFolderInDropdownScenario);

    private void NewFolderInDropdownScenario()
    {
        var vaultPath = CreateFixtureVault(Root);
        var dataDir = Path.Combine(Root, "app-data");
        Directory.CreateDirectory(dataDir);
        File.WriteAllText(Path.Combine(dataDir, "settings.json"),
            $$"""{ "RecentVaults": [ {{System.Text.Json.JsonSerializer.Serialize(vaultPath)}} ], "LastVaultPath": {{System.Text.Json.JsonSerializer.Serialize(vaultPath)}}, "AutoLockMinutes": 0, "ClipboardClearSeconds": 0 }""");

        var window = Launch(dataDir);
        var cf = Cf;

        var secret = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "the unlock box");
        secret.Patterns.Value.Pattern.SetValue(MasterPassword);
        window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Nav")), "the vault shell", 30);

        // Open the new login editor.
        OpenMenu(window.FindFirstDescendant(cf.ByAutomationId("NewButton")), "Login").AsMenuItem().Invoke();
        var nameBox = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("NameBox")), "the name box");
        var folderBox = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("FolderBox")), "the folder box").AsComboBox();
        Assert.Equal("No folder", folderBox.SelectedItem?.Name);

        // Pick "New folder…", then cancel: selection reverts to "No folder".
        SelectNewFolderOption(folderBox);
        var cancelButton = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("CloseButton")), "the New folder dialog Cancel button");
        cancelButton.AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("CloseButton")) is null ? "ok" : null, "the New folder dialog to close");
        Thread.Sleep(300); // ShowAsync finishes after the ContentDialog's close animation.
        Wait(() => folderBox.SelectedItem?.Name == "No folder" ? "ok" : null, "folder selection to revert to No folder", 5);

        // Pick "New folder…" again and create "Work": it is added and selected automatically.
        SelectNewFolderOption(folderBox);
        var folderNameInput = Wait(
            () => window.FindFirstDescendant(cf.ByName("Name (use / to nest, e.g. Work/Servers)").And(cf.ByControlType(ControlType.Edit))),
            "the New folder name input");
        folderNameInput.Patterns.Value.Pattern.SetValue("Work");
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("PrimaryButton")), "the New folder dialog Create button").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("PrimaryButton")) is null ? "ok" : null, "the New folder dialog to close");
        Wait(() => folderBox.SelectedItem?.Name == "Work" ? "ok" : null, "the newly created folder to be selected", 10);

        // Save the new login and verify it lives in the new folder.
        nameBox.Patterns.Value.Pattern.SetValue("Work account");
        window.FindFirstDescendant(cf.ByName("Save").And(cf.ByControlType(ControlType.Button))).AsButton().Invoke();
        var detailFolder = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("DetailFolder")), "the saved login's folder in the detail view", 10);
        Assert.Equal("Work", detailFolder.Name);

        // The new folder also appears in the navigation pane under Folders.
        var foldersNav = Wait(() => window.FindFirstDescendant(cf.ByName("Folders").And(cf.ByControlType(ControlType.ListItem))), "the Folders group");
        if (foldersNav.Patterns.ExpandCollapse.IsSupported && foldersNav.Patterns.ExpandCollapse.Pattern.ExpandCollapseState.Value == ExpandCollapseState.Collapsed)
            foldersNav.Patterns.ExpandCollapse.Pattern.Expand();
        Wait(() => window.FindFirstDescendant(cf.ByName("Work").And(cf.ByControlType(ControlType.ListItem))), "the Work folder in the sidebar", 10);
    }

    private void SelectNewFolderOption(ComboBox folderBox)
    {
        folderBox.Expand();
        var item = Wait(() => folderBox.Items.FirstOrDefault(i => i.Name == "New folder\u2026"), "the \"New folder…\" dropdown option");
        item.Patterns.SelectionItem.Pattern.Select();
        if (folderBox.Patterns.ExpandCollapse.IsSupported && folderBox.ExpandCollapseState == ExpandCollapseState.Expanded)
            folderBox.Collapse();
    }
}
