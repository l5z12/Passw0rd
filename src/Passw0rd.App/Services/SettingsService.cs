using System.Text.Json;
using System.Text.Json.Serialization;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Non-secret app preferences (paths and toggles only). Stored as JSON in the data folder.</summary>
public sealed class AppSettings
{
    /// <summary>Minutes of system-wide inactivity before every vault locks; 0 = never.</summary>
    public int AutoLockMinutes { get; set; } = 15;
    public bool LockOnSystemLock { get; set; } = true;
    public bool LockOnSleep { get; set; } = true;
    public bool LockOnMinimize { get; set; }
    /// <summary>Seconds before a copied secret is cleared from the clipboard; 0 = never.</summary>
    public int ClipboardClearSeconds { get; set; } = 30;
    public bool CaptureProtection { get; set; } = true;
    /// <summary>Simulated input (SendInput: on-screen keyboards, voice control, remote control, or another program) keeps the vaults unlocked too.</summary>
    public bool IdleCountsSimulatedInput { get; set; }
    /// <summary>Master switch: type secrets on Passw0rd's isolated secure desktop (sub-settings choose which prompts).</summary>
    public bool SecureDesktopPassword { get; set; }
    /// <summary>Use the secure desktop when unlocking a vault with its master password (when <see cref="SecureDesktopPassword"/> is on).</summary>
    public bool SecureDesktopUnlock { get; set; } = true;
    /// <summary>Use the secure desktop when verifying passwords, re-prompting, or confirming credential changes (when <see cref="SecureDesktopPassword"/> is on).</summary>
    public bool SecureDesktopVerify { get; set; } = true;
    /// <summary>Use the secure desktop when unlocking or verifying with a recovery key (when <see cref="SecureDesktopPassword"/> is on; paste doesn't work there).</summary>
    public bool SecureDesktopRecoveryKey { get; set; }
    /// <summary>Per-vault override of secure desktop settings, by upper-cased <c>VaultInfo.Path</c> (file path, or <c>"bitwarden:"</c> and user id). Missing: follow the global default. Signed with Windows Hello.</summary>
    public Dictionary<string, VaultSecureDesktopConfig> VaultSecureDesktop { get; set; } = [];
    /// <summary>When Windows Hello unlock is turned on for a vault, offer Windows Hello first and prompt automatically (the default for vaults without their own setting).</summary>
    public bool PreferWindowsHello { get; set; } = true;
    /// <summary>Per-vault override of <see cref="PreferWindowsHello"/>, by upper-cased <c>VaultInfo.Path</c> (a file path, or <c>"bitwarden:"</c> and the user id). Missing: follow the global default.</summary>
    public Dictionary<string, bool> VaultPreferWindowsHello { get; set; } = [];
    /// <summary>Base64 Windows Hello signature over <see cref="SettingsService.ProtectedText"/> (null: unsigned).</summary>
    public string? SecuritySignature { get; set; }
    /// <summary>Show login requests from other devices (login with device) for approval.</summary>
    public bool ApproveLoginRequests { get; set; }
    public string Theme { get; set; } = "System";
    public List<string> RecentVaults { get; set; } = [];
    /// <summary>The order the vaults are listed in, by VaultInfo.Path (a file, or "bitwarden:" and
    /// the user id). New vaults go last; the user changes it with Reorder vaults.</summary>
    public List<string> VaultOrder { get; set; } = [];
    public string? LastVaultPath { get; set; }
    /// <summary>Last Bitwarden server chosen on the login page (0 US, 1 EU, 2 self-hosted).</summary>
    public int BitwardenRegion { get; set; }
    public string? BitwardenServerUrl { get; set; }
    /// <summary>The SSO identifier last used on the login page (not secret).</summary>
    public string? BitwardenSsoIdentifier { get; set; }
    /// <summary>List the vaults' passkeys (sites and account names, no keys) for Windows' autofill suggestions.</summary>
    public bool PasskeyAutofill { get; set; } = true;
    /// <summary>UI language override ("" = Windows' language; "qps-ploc" = pseudo-localized, for testing). Applies at the next start.</summary>
    public string Language { get; set; } = "";
    /// <summary>Show website icons (asks the icons service for each site's icon; off by default for privacy).</summary>
    public bool ShowWebsiteIcons { get; set; }
    /// <summary>Minimizing hides the window; the notification-area icon brings it back.</summary>
    public bool MinimizeToTray { get; set; }
    /// <summary>Closing the window keeps Passw0rd running in the notification area.</summary>
    public bool CloseToTray { get; set; }
    /// <summary>Serve the SSH keys of unlocked vaults on the OpenSSH agent pipe.</summary>
    public bool SshAgent { get; set; }
    /// <summary>Let the Passw0rd browser extension connect (registers the native-messaging host for Chrome, Edge and Firefox).</summary>
    public bool BrowserIntegration { get; set; }
    /// <summary>How saved URIs without their own setting match pages (<c>UriMatch</c> numbering; 0 = base domain).</summary>
    public int DefaultUriMatch { get; set; }
    /// <summary>The user's equivalent domains: each entry is one set, domains separated by commas.</summary>
    public List<string> EquivalentDomains { get; set; } = [];
    /// <summary>KeePass databases: the key file last used, by upper-cased database path (paths only, no secrets).</summary>
    public Dictionary<string, string> KeePassKeyFiles { get; set; } = [];
    /// <summary>KeePass databases: the YubiKey slot last used (1 or 2), by database path.</summary>
    public Dictionary<string, int> KeePassYubiKeySlots { get; set; } = [];
    /// <summary>Vault files the user named for while they're locked, by upper-cased path. Missing:
    /// the file name (the vault's own name is encrypted in the file).</summary>
    public Dictionary<string, LockedVaultName> LockedVaultNames { get; set; } = [];
    public GeneratorSettings Generator { get; set; } = new();
    /// <summary>Where the main window was when it last closed (null: Windows places it).</summary>
    public WindowPlacement? MainWindow { get; set; }
    /// <summary>After a vault unlocks, say how many of its items have expired or expire within
    /// <see cref="ExpiryNoticeDays"/> days, as KeePassXC does; -1: don't.</summary>
    public int ExpiryNoticeDays { get; set; } = 3;
    /// <summary>What to show while a vault health check runs (<see cref="HealthProgressMode"/>).</summary>
    public string HealthProgressDetail { get; set; } = HealthProgressMode.Progress;
    /// <summary>Widths the user dragged panes to (menu, item list, Send list), by pane; missing: the default.</summary>
    public Dictionary<string, double> PaneWidths { get; set; } = [];
}

/// <summary>How much detail to show while a vault health check runs.</summary>
public static class HealthProgressMode
{
    public const string Off = "off";
    public const string Step = "step";
    public const string Progress = "progress";
    public const string Log = "log";

    public static string Normalize(string? value) => value switch
    {
        Off or Step or Progress or Log => value,
        _ => Progress,
    };
}

/// <summary>Main window bounds in physical pixels (as <c>AppWindow</c> reports them) and whether it was maximized.</summary>
public sealed class WindowPlacement
{
    public int X { get; set; }
    public int Y { get; set; }
    public int Width { get; set; }
    public int Height { get; set; }
    public bool Maximized { get; set; }
}

/// <summary>Per-vault secure desktop override (signed with Windows Hello as part of security settings).</summary>
public sealed class VaultSecureDesktopConfig
{
    public bool Enabled { get; set; }
    public bool Unlock { get; set; } = true;
    public bool Verify { get; set; } = true;
    public bool RecoveryKey { get; set; }
}

/// <summary>What a locked vault file is called on this PC (Vault settings › Name while locked).
/// Stored unencrypted, which the setting says.</summary>
public sealed class LockedVaultName
{
    /// <summary>The vault's own name, brought up to date each time it is unlocked.</summary>
    public bool OwnName { get; set; }
    /// <summary>The name shown while locked: the vault's own (OwnName) or one the user typed.</summary>
    public string Name { get; set; } = "";
}

public sealed class GeneratorSettings
{
    public string Kind { get; set; } = "password";
    public int Length { get; set; } = 20;
    public bool Uppercase { get; set; } = true;
    public bool Lowercase { get; set; } = true;
    public bool Numbers { get; set; } = true;
    public bool Special { get; set; } = true;
    public int MinNumbers { get; set; } = 1;
    public int MinSpecial { get; set; } = 1;
    public bool AvoidAmbiguous { get; set; }
    public int Words { get; set; } = 6;
    public string Separator { get; set; } = "-";
    public bool Capitalize { get; set; }
    public bool IncludeNumber { get; set; }
    public string UsernameKind { get; set; } = "word";
    public string UsernameEmail { get; set; } = "";
    public string UsernameDomain { get; set; } = "";
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(AppSettings))]
internal sealed partial class SettingsJsonContext : JsonSerializerContext;

public sealed class SettingsService
{
    private readonly string _path = Path.Combine(AppPaths.DataRoot, "settings.json");

    public SettingsService()
    {
        Current = Load();
    }

    public AppSettings Current { get; }

    public event EventHandler? Changed;

    private AppSettings Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                var loaded = JsonSerializer.Deserialize(File.ReadAllText(_path), SettingsJsonContext.Default.AppSettings) ?? new();
                loaded.VaultPreferWindowsHello ??= [];
                loaded.VaultSecureDesktop ??= [];
                return loaded;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // Unreadable settings fall back to secure defaults.
        }
        return new();
    }

    // ---- security settings, signed with Windows Hello ----
    //
    // Any program running as the user can edit settings.json. The settings below protect against
    // such programs (they keep vaults from staying unlocked, secrets from staying on the
    // clipboard, the window from being captured), so values other than the defaults carry a
    // Windows Hello signature. Without a valid one at start, the defaults apply again.

    /// <summary>The security settings as the text that is signed (fixed order, invariant culture).</summary>
    public static string ProtectedText(AppSettings s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var text = string.Create(System.Globalization.CultureInfo.InvariantCulture,
            $"AutoLockMinutes={s.AutoLockMinutes}\nLockOnSystemLock={s.LockOnSystemLock}\nLockOnSleep={s.LockOnSleep}\nLockOnMinimize={s.LockOnMinimize}\nClipboardClearSeconds={s.ClipboardClearSeconds}\nCaptureProtection={s.CaptureProtection}\nIdleCountsSimulatedInput={s.IdleCountsSimulatedInput}\nSecureDesktopPassword={s.SecureDesktopPassword}\n");
        // Only append secure-desktop sub-settings when they differ from defaults so existing
        // signed configs remain valid on upgrade while any tamper still invalidates the signature.
        if (!s.SecureDesktopUnlock)
            text += "SecureDesktopUnlock=False\n";
        if (!s.SecureDesktopVerify)
            text += "SecureDesktopVerify=False\n";
        if (s.SecureDesktopRecoveryKey)
            text += "SecureDesktopRecoveryKey=True\n";
        if (s.VaultSecureDesktop is { Count: > 0 })
        {
            foreach (var (rawKey, cfg) in s.VaultSecureDesktop
                .Where(kv => !string.IsNullOrEmpty(kv.Key) && kv.Value is not null)
                .OrderBy(kv => kv.Key.ToUpperInvariant(), StringComparer.Ordinal))
            {
                var cleanKey = rawKey.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal).ToUpperInvariant();
                if (cleanKey.Length == 0)
                    continue;
                var bits = string.Concat(
                    cfg.Enabled ? "1" : "0",
                    cfg.Unlock ? "1" : "0",
                    cfg.Verify ? "1" : "0",
                    cfg.RecoveryKey ? "1" : "0");
                text += $"VaultSecureDesktop={bits}:{cleanKey}\n";
            }
        }
        return text;
    }

    public bool UseSecureDesktopForUnlock => Current.SecureDesktopPassword && Current.SecureDesktopUnlock;
    public bool UseSecureDesktopForVerify => Current.SecureDesktopPassword && Current.SecureDesktopVerify;
    public bool UseSecureDesktopForRecoveryKey => Current.SecureDesktopPassword && Current.SecureDesktopRecoveryKey;

    /// <summary>The vault's own secure desktop override (null: follow Passw0rd's global setting).</summary>
    public VaultSecureDesktopConfig? VaultSecureDesktopFor(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return null;
        return Current.VaultSecureDesktop?.TryGetValue(path.ToUpperInvariant(), out var cfg) == true ? cfg : null;
    }

    public bool UseSecureDesktopForUnlockOf(VaultInfo? vault) => UseSecureDesktopForUnlockOf(vault?.Path);
    public bool UseSecureDesktopForUnlockOf(string? vaultPath)
        => VaultSecureDesktopFor(vaultPath) is { } cfg ? cfg.Enabled && cfg.Unlock : UseSecureDesktopForUnlock;

    public bool UseSecureDesktopForVerifyOf(VaultInfo? vault) => UseSecureDesktopForVerifyOf(vault?.Path);
    public bool UseSecureDesktopForVerifyOf(string? vaultPath)
        => VaultSecureDesktopFor(vaultPath) is { } cfg ? cfg.Enabled && cfg.Verify : UseSecureDesktopForVerify;

    public bool UseSecureDesktopForRecoveryKeyOf(VaultInfo? vault) => UseSecureDesktopForRecoveryKeyOf(vault?.Path);
    public bool UseSecureDesktopForRecoveryKeyOf(string? vaultPath)
        => VaultSecureDesktopFor(vaultPath) is { } cfg ? cfg.Enabled && cfg.RecoveryKey : UseSecureDesktopForRecoveryKey;

    /// <summary>Sets or clears a vault's secure desktop override (signed with Windows Hello when set up).</summary>
    public Task<(bool Saved, string? Error)> SetVaultSecureDesktopAsync(string path, VaultSecureDesktopConfig? config)
    {
        if (string.IsNullOrEmpty(path))
            return Task.FromResult<(bool, string?)>((false, null));
        var key = path.ToUpperInvariant();
        return UpdateProtectedAsync(s =>
        {
            var map = s.VaultSecureDesktop ??= [];
            if (config is null)
            {
                map.Remove(key);
            }
            else
            {
                map[key] = new VaultSecureDesktopConfig
                {
                    Enabled = config.Enabled,
                    Unlock = config.Unlock,
                    Verify = config.Verify,
                    RecoveryKey = config.RecoveryKey,
                };
            }
        });
    }

    private static readonly string s_defaultText = ProtectedText(new AppSettings());
    private readonly SemaphoreSlim _protectedGate = new(1, 1);

    /// <summary>Set at start when the security settings were reset (changed outside Passw0rd).</summary>
    public bool ProtectedSettingsReset { get; private set; }

    /// <summary>Whether the security settings are signed (false: the defaults, or no Windows Hello).</summary>
    public bool ProtectedSettingsSigned => Current.SecuritySignature is { Length: > 0 };

    private static void ResetProtected(AppSettings s)
    {
        var d = new AppSettings();
        s.AutoLockMinutes = d.AutoLockMinutes;
        s.LockOnSystemLock = d.LockOnSystemLock;
        s.LockOnSleep = d.LockOnSleep;
        s.LockOnMinimize = d.LockOnMinimize;
        s.ClipboardClearSeconds = d.ClipboardClearSeconds;
        s.CaptureProtection = d.CaptureProtection;
        s.IdleCountsSimulatedInput = d.IdleCountsSimulatedInput;
        s.SecureDesktopPassword = d.SecureDesktopPassword;
        s.SecureDesktopUnlock = d.SecureDesktopUnlock;
        s.SecureDesktopVerify = d.SecureDesktopVerify;
        s.SecureDesktopRecoveryKey = d.SecureDesktopRecoveryKey;
        s.VaultSecureDesktop = [];
        s.SecuritySignature = null;
    }

    /// <summary>
    /// Run once after the core starts, before windows open: security settings other than the
    /// defaults need a valid signature, else they go back to the defaults
    /// (<see cref="ProtectedSettingsReset"/>). Without Windows Hello they are taken as they are.
    /// </summary>
    public async Task CheckProtectedAsync()
    {
        var text = ProtectedText(Current);
        if (text == s_defaultText)
            return;
        SettingsTrust trust;
        try
        {
            var signature = Current.SecuritySignature is { Length: > 0 } b64 ? Convert.FromBase64String(b64) : [];
            trust = await App.Core.VerifySettingsAsync(System.Text.Encoding.UTF8.GetBytes(text), signature);
        }
        catch (Exception ex) when (ex is Passw0rd.Core.CoreException or FormatException)
        {
            trust = SettingsTrust.Invalid;
        }
        if (trust != SettingsTrust.Invalid)
            return;
        Update(ResetProtected);
        ProtectedSettingsReset = true;
    }

    /// <summary>
    /// Changes security settings. Values other than the defaults are signed first, which shows
    /// the Windows Hello prompt; without Hello they are saved unsigned. Returns false (nothing
    /// changed) if Hello was cancelled or failed, with the reason in <c>Error</c> unless cancelled.
    /// </summary>
    public async Task<(bool Saved, string? Error)> UpdateProtectedAsync(Action<AppSettings> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        await _protectedGate.WaitAsync();
        try
        {
            var next = JsonSerializer.Deserialize(JsonSerializer.Serialize(Current, SettingsJsonContext.Default.AppSettings), SettingsJsonContext.Default.AppSettings)!;
            change(next);
            var text = ProtectedText(next);
            string? signature = null;
            // Also sign/sync when reverting back to defaults (e.g. turning off SecureDesktopPassword
            // or removing a per-vault override) so the Rust core updates its enforced SecureDesktopPolicy.
            var mustSyncCore = text != s_defaultText || ProtectedText(Current) != text;
            if (mustSyncCore)
            {
                var bytes = System.Text.Encoding.UTF8.GetBytes(text);
                try
                {
                    var sig = Convert.ToBase64String(await App.Core.SignSettingsAsync(bytes));
                    signature = text == s_defaultText ? null : sig;
                }
                catch (Passw0rd.Core.CoreException ex) when (ex.Code == ErrorCode.Unsupported)
                {
                    // No Windows Hello: verify updates the core's SecureDesktopPolicy without a signature.
                    // Reject if Hello check failed transiently (SettingsTrust.Invalid) or IPC errored
                    // so C# settings never diverge from the core's enforced policy.
                    try
                    {
                        var trust = await App.Core.VerifySettingsAsync(bytes, []);
                        if (trust == SettingsTrust.Invalid)
                            return (false, "Could not verify security settings with Windows Hello.");
                    }
                    catch (Passw0rd.Core.CoreException verifyEx)
                    {
                        return (false, verifyEx.Message);
                    }
                }
                catch (Passw0rd.Core.CoreException ex)
                {
                    return (false, ex.Code == ErrorCode.Cancelled ? null : ex.Message);
                }
            }
            Update(s =>
            {
                change(s);
                s.SecuritySignature = signature;
            });
            return (true, null);
        }
        finally
        {
            _protectedGate.Release();
        }
    }

    /// <summary>Applies <paramref name="change"/> and persists (atomic replace).</summary>
    public void Update(Action<AppSettings> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        change(Current);
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(Current, SettingsJsonContext.Default.AppSettings));
        File.Move(tmp, _path, overwrite: true);
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public void RememberVault(string path)
    {
        Update(s =>
        {
            s.RecentVaults.RemoveAll(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase));
            s.RecentVaults.Insert(0, path);
            if (s.RecentVaults.Count > 10)
                s.RecentVaults.RemoveRange(10, s.RecentVaults.Count - 10);
            s.LastVaultPath = path;
        });
    }

    /// <summary>Remembers how a KeePass database was opened (key file path and YubiKey slot; never secrets).</summary>
    public void RememberKeePassKey(string databasePath, string? keyFile, int yubiKeySlot)
    {
        var key = databasePath.ToUpperInvariant();
        Update(s =>
        {
            if (string.IsNullOrEmpty(keyFile))
                s.KeePassKeyFiles.Remove(key);
            else
                s.KeePassKeyFiles[key] = keyFile;
            if (yubiKeySlot is 1 or 2)
                s.KeePassYubiKeySlots[key] = yubiKeySlot;
            else
                s.KeePassYubiKeySlots.Remove(key);
        });
    }

    public (string? KeyFile, int YubiKeySlot) KeePassKeyFor(string databasePath)
    {
        var key = databasePath.ToUpperInvariant();
        return (Current.KeePassKeyFiles.GetValueOrDefault(key), Current.KeePassYubiKeySlots.GetValueOrDefault(key));
    }

    /// <summary>The name chosen for a vault file while it is locked; null: its file name.</summary>
    public LockedVaultName? LockedNameFor(string path) => Current.LockedVaultNames.GetValueOrDefault(path.ToUpperInvariant());

    /// <summary>Sets what a vault file is called while locked; null goes back to its file name.</summary>
    public void SetLockedName(string path, LockedVaultName? name)
    {
        var key = path.ToUpperInvariant();
        Update(s =>
        {
            if (name is null)
                s.LockedVaultNames.Remove(key);
            else
                s.LockedVaultNames[key] = name;
        });
    }

    /// <summary>The vault's own override for preferring Windows Hello (null: follow <see cref="AppSettings.PreferWindowsHello"/>).</summary>
    public bool? VaultPreferWindowsHelloFor(string path) =>
        path.Length > 0 && Current.VaultPreferWindowsHello?.TryGetValue(path.ToUpperInvariant(), out var prefer) == true ? prefer : null;

    /// <summary>Whether unlocking <paramref name="vault"/> should prefer Windows Hello over the master password.</summary>
    public bool ShouldPreferWindowsHello(VaultInfo vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        return vault.HelloEnabled && (VaultPreferWindowsHelloFor(vault.Path) ?? Current.PreferWindowsHello);
    }

    /// <summary>Sets a vault's override for preferring Windows Hello; null follows the global default.</summary>
    public void SetVaultPreferWindowsHello(string path, bool? prefer)
    {
        if (path.Length == 0)
            return;
        var key = path.ToUpperInvariant();
        Update(s =>
        {
            var overrides = s.VaultPreferWindowsHello ??= [];
            if (prefer is { } value)
                overrides[key] = value;
            else
                overrides.Remove(key);
        });
    }

    public void ForgetVault(string path)
    {
        var key = path.ToUpperInvariant();
        Update(s =>
        {
            s.RecentVaults.RemoveAll(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase));
            s.VaultOrder.RemoveAll(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase));
            s.LockedVaultNames.Remove(key);
            s.VaultPreferWindowsHello?.Remove(key);
            if (string.Equals(s.LastVaultPath, path, StringComparison.OrdinalIgnoreCase))
                s.LastVaultPath = s.RecentVaults.FirstOrDefault();
        });
    }
}
