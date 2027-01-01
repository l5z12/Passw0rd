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
    private static string CreateFixtureVault(string dir, string fileName = "UiTest.pw0vault", string vaultName = "UI test vault")
    {
        var path = Path.Combine(dir, fileName);
        using var core = CoreClient.Initialize(new InitConfig { DataDir = Path.Combine(dir, "fixture-core-" + Path.GetFileNameWithoutExtension(fileName)), AppVersion = "uitest" });
        using var pw = new SecureInputBuffer();
        foreach (var c in MasterPassword)
            pw.Append(c);
        var created = core.CreateLocalVaultAsync(path, vaultName, pw).GetAwaiter().GetResult();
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
    public void Unlock_vault_picker_keeps_selection_across_switches_reloads_and_locks() => Run(UnlockVaultPickerScenario);

    private void UnlockVaultPickerScenario()
    {
        // Give the first vault a locked file name ("AlphaFile") that differs from its unlocked
        // internal name ("Beta Vault"), matching the second vault's name. While the first vault is
        // unlocked, ShellPage.ListName disambiguates the second vault to "Beta Vault (BetaDir)".
        // When background auto-lock locks the first vault, its name reverts to "AlphaFile" and the
        // selected picker entry itself changes ("Beta Vault (BetaDir)" -> "Beta Vault"), giving a
        // deterministic signal that the refresh completed and proving selection survives replacement.
        var alphaDir = Path.Combine(Root, "AlphaDir");
        var betaDir = Path.Combine(Root, "BetaDir");
        Directory.CreateDirectory(alphaDir);
        Directory.CreateDirectory(betaDir);
        var first = CreateFixtureVault(alphaDir, "AlphaFile.pw0vault", "Beta Vault");
        var second = CreateFixtureVault(betaDir, "Beta Vault.pw0vault", "Beta Vault");
        var dataDir = Path.Combine(Root, "app-data");
        var settingsPath = Path.Combine(dataDir, "settings.json");
        Directory.CreateDirectory(dataDir);
        File.WriteAllText(settingsPath,
            $$"""{ "RecentVaults": [ {{System.Text.Json.JsonSerializer.Serialize(first)}}, {{System.Text.Json.JsonSerializer.Serialize(second)}} ], "LastVaultPath": {{System.Text.Json.JsonSerializer.Serialize(first)}}, "AutoLockMinutes": 0, "ClipboardClearSeconds": 0 }""");

        var window = Launch(dataDir);
        var cf = Cf;

        // 1. Initial load: AlphaFile is selected with a human-readable accessible name.
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "the unlock box");
        var picker = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("VaultPicker")), "the vault picker").AsComboBox();
        Assert.Equal("AlphaFile", picker.SelectedItem?.Name);
        Shot("unlock-picker-initial");

        // 2. Switching via the picker navigates to Beta Vault and keeps Beta Vault selected.
        SelectComboOption(picker, "Beta Vault");
        Wait(() => window.FindFirstDescendant(cf.ByName("Beta Vault").And(cf.ByControlType(ControlType.Text))), "Beta Vault unlock page");
        picker = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("VaultPicker")), "Beta Vault's picker").AsComboBox();
        Wait(() => picker.SelectedItem?.Name == "Beta Vault" ? "ok" : null, "Beta Vault selected in picker", 5);
        Shot("unlock-picker-switched");

        // 3. Unlock Beta Vault, enable PIN unlock, and lock back to UnlockPage.
        var secret = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "Beta Vault's unlock box");
        secret.Patterns.Value.Pattern.SetValue(MasterPassword);
        window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Nav")), "Beta Vault shell", 30);

        Select(window.FindFirstDescendant(cf.ByName("Vault settings").And(cf.ByControlType(ControlType.ListItem))));
        var pinToggle = Wait(() => window.FindFirstDescendant(cf.ByName("Unlock with a PIN").And(cf.ByControlType(ControlType.Button))), "the PIN toggle");
        pinToggle.Patterns.Toggle.Pattern.Toggle();
        var pinInput = Wait(() => window.FindFirstDescendant(cf.ByName("PIN").And(cf.ByControlType(ControlType.Edit))), "the new PIN box");
        var pinConfirm = Wait(() => window.FindFirstDescendant(cf.ByName("Confirm").And(cf.ByControlType(ControlType.Edit))), "the confirm PIN box");
        pinInput.Patterns.Value.Pattern.SetValue("2468");
        pinConfirm.Patterns.Value.Pattern.SetValue("2468");
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("PrimaryButton")), "the Set PIN button").AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("PrimaryButton")) is null ? "ok" : null, "the Set PIN dialog to close");
        // Wait for ShowAsync + Publish(info) to finish updating VaultSettingsPage before locking.
        Wait(() => window.FindFirstDescendant(cf.ByName("Until Passw0rd closes; then the master password is needed. Turned off after 5 wrong attempts.")), "the updated PIN setting detail", 10);

        window.FindFirstDescendant(cf.ByName("Lock")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "Beta Vault unlock page after locking");
        picker = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("VaultPicker")), "Beta Vault's picker after locking").AsComboBox();
        Assert.Equal("Beta Vault", picker.SelectedItem?.Name);

        // 4. Trigger PinDisabled (5 wrong PINs): UnlockPage calls ReloadAsync, replacing Beta Vault's
        // VaultInfo in App.Vaults.Vaults while staying on the same page. Confirm ReloadAsync updated
        // PinEnabled to false (UsePinLink stays hidden in password mode) and the picker stays selected.
        Wait(() => window.FindFirstDescendant(cf.ByName("PIN").And(cf.ByControlType(ControlType.Edit))), "the PIN unlock box", 10);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var box = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "the PIN box");
            box.Patterns.Value.Pattern.SetValue("0000");
            window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).AsButton().Invoke();
            Wait(() => window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).IsEnabled ? "ok" : null, "unlock attempt to finish", 10);
        }
        Wait(() => window.FindFirstDescendant(cf.ByName("Master password").And(cf.ByControlType(ControlType.Edit))), "fallback to master password after PIN lockout", 10);
        Wait(() => window.FindFirstDescendant(cf.ByName("Too many wrong PIN attempts. PIN unlock was turned off; use your master password.")), "the PIN-disabled notice", 10);
        Assert.Null(window.FindFirstDescendant(cf.ByAutomationId("UsePinLink")));
        picker = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("VaultPicker")), "Beta Vault's picker after PIN lockout").AsComboBox();
        Assert.Equal("Beta Vault", picker.SelectedItem?.Name);
        Shot("unlock-picker-after-reload");

        // 5. Unlock AlphaFile (whose unlocked name is "Beta Vault"), enable Lock when minimized, and
        // switch to locked Beta Vault. Because both vaults now share the name "Beta Vault", the picker
        // selects "Beta Vault (BetaDir)". Minimizing locks AlphaFile back to "AlphaFile", replacing the
        // picker's items (including the selected entry) back to "Beta Vault".
        SelectComboOption(picker, "AlphaFile");
        Wait(() => window.FindFirstDescendant(cf.ByName("AlphaFile").And(cf.ByControlType(ControlType.Text))), "AlphaFile unlock page");
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "AlphaFile's unlock box").Patterns.Value.Pattern.SetValue(MasterPassword);
        window.FindFirstDescendant(cf.ByAutomationId("UnlockButton")).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Nav")), "AlphaFile shell", 30);

        Select(window.FindFirstDescendant(cf.ByName("Settings").And(cf.ByControlType(ControlType.ListItem))));
        var minimizeToggle = Wait(() => window.FindFirstDescendant(cf.ByName("Lock when minimized").And(cf.ByControlType(ControlType.Button))), "the minimize toggle");
        minimizeToggle.Patterns.Toggle.Pattern.Toggle();
        var persistedMinimize = Retry.WhileNull(() =>
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(settingsPath));
            return doc.RootElement.TryGetProperty("LockOnMinimize", out var p) && p.GetBoolean() ? "ok" : null;
        }, TimeSpan.FromSeconds(5), ignoreException: true).Result;
        Assert.Equal("ok", persistedMinimize);

        OpenMenu(window.FindFirstDescendant(cf.ByAutomationId("VaultButton")), "Beta Vault (BetaDir)").Patterns.Toggle.Pattern.Toggle();
        Wait(() => window.FindFirstDescendant(cf.ByName("Beta Vault").And(cf.ByControlType(ControlType.Text))), "Beta Vault unlock page while AlphaFile is unlocked");
        picker = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("VaultPicker")), "Beta Vault's picker before minimize").AsComboBox();
        Assert.Equal("Beta Vault (BetaDir)", picker.SelectedItem?.Name);

        window.Patterns.Window.Pattern.SetWindowVisualState(WindowVisualState.Minimized);
        // Wait deterministically for background auto-lock to revert AlphaFile's name and replace the
        // selected picker entry ("Beta Vault (BetaDir)" -> "Beta Vault") while keeping it selected.
        Wait(() => picker.SelectedItem?.Name == "Beta Vault" ? "ok" : null, "background auto-lock to refresh Beta Vault's picker entry", 10);
        RestoreWithoutActivating();
        picker = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("VaultPicker")), "Beta Vault's picker after background auto-lock").AsComboBox();
        Assert.Equal("Beta Vault", picker.SelectedItem?.Name);

        // Confirm AlphaFile itself is locked: switching to it lands on UnlockPage, not ShellPage.
        SelectComboOption(picker, "AlphaFile");
        Wait(() => window.FindFirstDescendant(cf.ByName("AlphaFile").And(cf.ByControlType(ControlType.Text))), "AlphaFile unlock page after background auto-lock");
        Wait(() => window.FindFirstDescendant(cf.ByAutomationId("Secret")), "AlphaFile's unlock box after background auto-lock");
        Assert.Null(window.FindFirstDescendant(cf.ByAutomationId("Nav")));
        picker = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("VaultPicker")), "AlphaFile's picker after background auto-lock").AsComboBox();
        Assert.Equal("AlphaFile", picker.SelectedItem?.Name);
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

    [Fact]
    public void Per_uri_match_modes_edit_display_and_persist() => Run(PerUriMatchModeScenario);

    private void PerUriMatchModeScenario()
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

        // Create a login with three URIs:
        // 1) Host with explicit :80 -> normalized to http://router.lan:80 (with Open button)
        // 2) Scheme-less Regular expression -> kept verbatim without https://
        // 3) https:// Regular expression (parseable as a URL) -> kept verbatim and Open suppressed
        OpenMenu(window.FindFirstDescendant(cf.ByAutomationId("NewButton")), "Login").AsMenuItem().Invoke();
        var nameBox = Wait(() => window.FindFirstDescendant(cf.ByAutomationId("NameBox")), "the name box");
        nameBox.Patterns.Value.Pattern.SetValue("Preview login");
        var firstUri = Wait(() => window.FindFirstDescendant(cf.ByName("Website").And(cf.ByControlType(ControlType.Edit))), "the first website box");
        firstUri.Patterns.Value.Pattern.SetValue("router.lan:80");
        var firstMatch = Wait(() => window.FindFirstDescendant(cf.ByName("URI match detection").And(cf.ByControlType(ControlType.ComboBox))), "the first URI match box").AsComboBox();
        Assert.Equal("Default", firstMatch.SelectedItem?.Name);
        SelectComboOption(firstMatch, "Host");

        var addWebsite = FindName("Add website", ControlType.Hyperlink, "the Add website link");
        addWebsite.Patterns.Invoke.Pattern.Invoke();
        addWebsite.Patterns.Invoke.Pattern.Invoke();
        var uriBoxes = Wait(() =>
        {
            var all = window.FindAllDescendants(cf.ByName("Website").And(cf.ByControlType(ControlType.Edit)));
            return all.Length == 3 ? all : null;
        }, "all three website boxes");
        var matchBoxes = Wait(() =>
        {
            var all = window.FindAllDescendants(cf.ByName("URI match detection").And(cf.ByControlType(ControlType.ComboBox)));
            return all.Length == 3 ? all : null;
        }, "all three URI match boxes");
        SelectComboOption(matchBoxes[1].AsComboBox(), "Regular expression");
        uriBoxes[1].Patterns.Value.Pattern.SetValue(@".*\.preview\.example\.com");
        SelectComboOption(matchBoxes[2].AsComboBox(), "Regular expression");
        uriBoxes[2].Patterns.Value.Pattern.SetValue("https://preview.example.com/.*");
        Shot("uri-match-editor");
        window.FindFirstDescendant(cf.ByName("Save").And(cf.ByControlType(ControlType.Button))).AsButton().Invoke();

        // Detail view shows each non-default match mode, preserves regexes verbatim, and hides Open for regexes even when https://.
        Wait(() => window.FindFirstDescendant(cf.ByName("Website · Host")), "the Host website label", 10);
        Assert.NotNull(window.FindFirstDescendant(cf.ByName("http://router.lan:80")));
        Assert.NotNull(window.FindFirstDescendant(cf.ByName("Website 2 · Regular expression")));
        Assert.NotNull(window.FindFirstDescendant(cf.ByName(@".*\.preview\.example\.com")));
        Assert.NotNull(window.FindFirstDescendant(cf.ByName("Website 3 · Regular expression")));
        Assert.NotNull(window.FindFirstDescendant(cf.ByName("https://preview.example.com/.*")));
        Assert.Single(window.FindAllDescendants(cf.ByName("Open").And(cf.ByControlType(ControlType.Button))));
        Shot("uri-match-detail");

        // Re-opening the editor restores all saved match modes; changing the first persists on save.
        window.FindFirstDescendant(cf.ByName("Edit").And(cf.ByControlType(ControlType.Button))).AsButton().Invoke();
        var reopenedMatches = Wait(() =>
        {
            var all = window.FindAllDescendants(cf.ByName("URI match detection").And(cf.ByControlType(ControlType.ComboBox)));
            return all.Length == 3 ? all : null;
        }, "reopened URI match boxes");
        Assert.Equal("Host", reopenedMatches[0].AsComboBox().SelectedItem?.Name);
        Assert.Equal("Regular expression", reopenedMatches[1].AsComboBox().SelectedItem?.Name);
        Assert.Equal("Regular expression", reopenedMatches[2].AsComboBox().SelectedItem?.Name);

        SelectComboOption(reopenedMatches[0].AsComboBox(), "Base domain");
        window.FindFirstDescendant(cf.ByName("Save").And(cf.ByControlType(ControlType.Button))).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Website · Base domain")), "the updated Base domain label", 10);
        Assert.NotNull(window.FindFirstDescendant(cf.ByName("Website 2 · Regular expression")));

        // Reverting back to Default clears the match suffix from the detail label.
        window.FindFirstDescendant(cf.ByName("Edit").And(cf.ByControlType(ControlType.Button))).AsButton().Invoke();
        var revertMatches = Wait(() =>
        {
            var all = window.FindAllDescendants(cf.ByName("URI match detection").And(cf.ByControlType(ControlType.ComboBox)));
            return all.Length == 3 ? all : null;
        }, "URI match boxes for revert");
        SelectComboOption(revertMatches[0].AsComboBox(), "Default");
        window.FindFirstDescendant(cf.ByName("Save").And(cf.ByControlType(ControlType.Button))).AsButton().Invoke();
        Wait(() => window.FindFirstDescendant(cf.ByName("Website")), "the plain Website label after reverting to Default", 10);
        Assert.Null(window.FindFirstDescendant(cf.ByName("Website · Base domain")));
    }

    private void SelectNewFolderOption(ComboBox folderBox) =>
        SelectComboOption(folderBox, "New folder\u2026");

    private void SelectComboOption(ComboBox box, string label)
    {
        box.Expand();
        var item = Wait(() => box.Items.FirstOrDefault(i => i.Name == label), $"the \"{label}\" dropdown option");
        item.Patterns.SelectionItem.Pattern.Select();
        if (box.Patterns.ExpandCollapse.IsSupported && box.ExpandCollapseState == ExpandCollapseState.Expanded)
            box.Collapse();
    }
}
