using Passw0rd.Core.Protocol;

namespace Passw0rd.Core;

/// <summary>Typed wrappers for every core operation.</summary>
public sealed partial class CoreClient
{
    /// <summary>
    /// Called (on a worker thread) when the core paused handing out secrets after many different
    /// items in a short time (<see cref="ErrorCode.SecretLimit"/>), with the core's reason. The
    /// shell asks the user and calls <see cref="AllowMoreSecretsAsync"/>; true repeats the request
    /// once.
    /// </summary>
    public Func<string, Task<bool>>? SecretLimitReached { get; set; }

    /// <summary>
    /// Called (on a worker thread) when a self-hosted server's certificate chain ended at another
    /// root than the remembered one (<see cref="ErrorCode.ServerRootChanged"/>). The shell shows
    /// <see cref="ListServerRootChangesAsync"/> and may accept with
    /// <see cref="TrustServerRootAsync"/>; true repeats the request once.
    /// </summary>
    public Func<Task<bool>>? ServerRootChanged { get; set; }

    private async Task<Response> Run(Request request, Response.ResultOneofCase expected, CancellationToken ct)
    {
        var response = await CallAsync(request, ct).ConfigureAwait(false);
        var retry = response.ResultCase == Response.ResultOneofCase.Error && response.Error.Code switch
        {
            ErrorCode.SecretLimit => SecretLimitReached is { } ask && await ask(response.Error.Message).ConfigureAwait(false),
            ErrorCode.ServerRootChanged => ServerRootChanged is { } review && await review().ConfigureAwait(false),
            _ => false,
        };
        if (retry)
            response = await CallAsync(request, ct).ConfigureAwait(false);
        return Expect(response, expected);
    }

    /// <summary>
    /// Switches the screen to Passw0rd's own desktop and asks for the password there; the text
    /// typed stays in the core. Dispose the buffer after use. Throws <see cref="ErrorCode.Cancelled"/>
    /// when the user cancels.
    /// </summary>
    public async Task<SecureInputBuffer> PromptSecureDesktopAsync(string caption, string message, bool dark, bool recoveryKey = false, string confirmLabel = "", CancellationToken ct = default)
    {
        var r = await Run(new Request
        {
            PromptSecureDesktop = new()
            {
                Caption = caption,
                Message = message,
                Dark = dark,
                RecoveryKey = recoveryKey,
                ConfirmLabel = confirmLabel,
            },
        }, Response.ResultOneofCase.SecureDesktopInput, ct).ConfigureAwait(false);
        return new SecureInputBuffer(r.SecureDesktopInput.Input.Id);
    }

    /// <summary>Self-hosted accounts whose server now presents a certificate from another root.</summary>
    public async Task<IReadOnlyList<ServerRootChange>> ListServerRootChangesAsync(CancellationToken ct = default)
        => Expect(await CallAsync(new Request { ListServerRootChanges = new() }, ct).ConfigureAwait(false), Response.ResultOneofCase.ServerRootChangeList).ServerRootChangeList.Changes;

    /// <summary>Accepts the account's new certificate root; Windows Hello confirms over <paramref name="hwnd"/> first.</summary>
    public async Task TrustServerRootAsync(string vaultId, nint hwnd, CancellationToken ct = default)
        => Expect(await CallAsync(new Request { TrustServerRoot = new() { VaultId = vaultId, Hwnd = (ulong)hwnd } }, ct).ConfigureAwait(false), Response.ResultOneofCase.Ok);

    /// <summary>
    /// The user allowed more copies and reveals after <see cref="ErrorCode.SecretLimit"/>. With
    /// Windows Hello set up, Hello confirms over <paramref name="hwnd"/> first.
    /// </summary>
    public async Task AllowMoreSecretsAsync(nint hwnd, CancellationToken ct = default)
        => await Ok(new Request { AllowMoreSecrets = new() { Hwnd = (ulong)hwnd } }, ct).ConfigureAwait(false);

    private async Task Ok(Request request, CancellationToken ct) => await Run(request, Response.ResultOneofCase.Ok, ct).ConfigureAwait(false);

    private async Task<VaultInfo> Vault(Request request, CancellationToken ct)
        => (await Run(request, Response.ResultOneofCase.Vault, ct).ConfigureAwait(false)).Vault;

    // ---- vaults ----

    public async Task<IReadOnlyList<VaultInfo>> ListVaultsAsync(CancellationToken ct = default)
        => (await Run(new Request { ListVaults = new() }, Response.ResultOneofCase.VaultList, ct).ConfigureAwait(false)).VaultList.Vaults;

    public async Task<CreatedVault> CreateLocalVaultAsync(string path, string name, SecureInputBuffer password, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        var request = new Request { CreateLocalVault = new() { Path = path, Name = name, Password = password.Ref } };
        return (await Run(request, Response.ResultOneofCase.CreatedVault, ct).ConfigureAwait(false)).CreatedVault;
    }

    /// <summary>A new KeePass database (KDBX 4.1). The password may be empty when a key file or YubiKey is given.</summary>
    /// <param name="decryptionTimeMs">How long opening should take on this PC (100 to 5000 ms; 0 = 1 s), as KeePassXC
    /// benchmarks new databases.</param>
    public async Task<CreatedVault> CreateKeePassDatabaseAsync(string path, string name, SecureInputBuffer password, string? keyFilePath, HardwareKeyRef? hardwareKey, uint decryptionTimeMs = 0, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        var create = new CreateLocalVaultRequest
        {
            Path = path,
            Name = name,
            Password = password.Ref,
            Format = VaultFormat.Kdbx,
            KeyFilePath = keyFilePath ?? "",
            KdbxDecryptionTimeMs = decryptionTimeMs,
        };
        if (hardwareKey is not null)
            create.HardwareKey = hardwareKey;
        return (await Run(new Request { CreateLocalVault = create }, Response.ResultOneofCase.CreatedVault, ct).ConfigureAwait(false)).CreatedVault;
    }

    public Task<VaultInfo> OpenLocalVaultAsync(string path, CancellationToken ct = default)
        => Vault(new Request { OpenLocalVault = new() { Path = path } }, ct);

    /// <summary>The master password; a vault with hardware key slots also asks its key (owned by <paramref name="hwnd"/>).</summary>
    public Task<VaultInfo> UnlockWithPasswordAsync(string vaultId, SecureInputBuffer password, nint hwnd = 0, bool requireSecureDesktop = false, CancellationToken ct = default)
        => Vault(new Request { UnlockVault = new() { VaultId = vaultId, Password = password.Ref, Hwnd = (ulong)hwnd, RequireSecureDesktop = requireSecureDesktop } }, ct);

    /// <summary>The device-local hardware key (set up with <see cref="SetHardwareUnlockAsync"/>).</summary>
    public Task<VaultInfo> UnlockWithHardwareKeyAsync(string vaultId, nint hwnd, CancellationToken ct = default)
        => Vault(new Request { UnlockVault = new() { VaultId = vaultId, HardwareUnlock = true, Hwnd = (ulong)hwnd } }, ct);

    /// <summary>Turns unlocking with a hardware key on this device on (asks the key now) or off.</summary>
    public Task<VaultInfo> SetHardwareUnlockAsync(string vaultId, bool enable, HardwareKeyRef? key, nint hwnd, CancellationToken ct = default)
    {
        var set = new SetHardwareUnlockRequest { VaultId = vaultId, Enable = enable, Hwnd = (ulong)hwnd };
        if (key is not null)
            set.Key = key;
        return Vault(new Request { SetHardwareUnlock = set }, ct);
    }

    /// <summary>Passw0rd vaults: a hardware key slot in the file (master password + key).</summary>
    public Task<VaultInfo> AddVaultHardwareKeyAsync(string vaultId, SecureInputBuffer password, HardwareKeyRef key, bool require, nint hwnd, CancellationToken ct = default)
        => Vault(new Request { AddVaultHardwareKey = new() { VaultId = vaultId, Password = password.Ref, Key = key, Require = require, Hwnd = (ulong)hwnd } }, ct);

    /// <summary>Ties a Passw0rd vault file to this PC's TPM, or undoes it (checks the master password).</summary>
    public Task<VaultInfo> SetDeviceBindingAsync(string vaultId, SecureInputBuffer password, bool bound, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        return Vault(new Request { SetDeviceBinding = new() { VaultId = vaultId, Password = password.Ref, Bound = bound } }, ct);
    }

    public Task<VaultInfo> RemoveVaultHardwareKeyAsync(string vaultId, SecureInputBuffer password, uint index, CancellationToken ct = default)
        => Vault(new Request { RemoveVaultHardwareKey = new() { VaultId = vaultId, Password = password.Ref, Index = index } }, ct);

    /// <summary>KeePass databases: the password with a key file and/or a YubiKey.</summary>
    public Task<VaultInfo> UnlockKeePassAsync(string vaultId, SecureInputBuffer password, string? keyFilePath, HardwareKeyRef? hardwareKey, bool requireSecureDesktop = false, CancellationToken ct = default)
    {
        var unlock = new UnlockVaultRequest { VaultId = vaultId, Password = password.Ref, KeyFilePath = keyFilePath ?? "", RequireSecureDesktop = requireSecureDesktop };
        if (hardwareKey is not null)
            unlock.HardwareKey = hardwareKey;
        return Vault(new Request { UnlockVault = unlock }, ct);
    }

    /// <summary>Writes a new random KeePass key file. Fails if the file exists.</summary>
    public Task GenerateKeyFileAsync(string path, CancellationToken ct = default)
        => Ok(new Request { GenerateKeyFile = new() { Path = path } }, ct);

    public async Task<HardwareKeyList> ListHardwareKeysAsync(CancellationToken ct = default)
        => (await Run(new Request { ListHardwareKeys = new() }, Response.ResultOneofCase.HardwareKeyList, ct).ConfigureAwait(false)).HardwareKeyList;

    /// <summary>KeePass databases: change the password, key file and/or YubiKey.</summary>
    public async Task<VaultInfo> ChangeKeePassKeyAsync(string vaultId, SecureInputBuffer? newPassword, string? keyFilePath, bool removeKeyFile, HardwareKeyRef? hardwareKey, bool removeHardwareKey, nint hwnd = 0, CancellationToken ct = default)
    {
        var change = new ChangeVaultPasswordRequest
        {
            VaultId = vaultId,
            KeepPassword = newPassword is null,
            KeyFilePath = keyFilePath ?? "",
            RemoveKeyFile = removeKeyFile,
            RemoveHardwareKey = removeHardwareKey,
            Hwnd = (ulong)hwnd,
        };
        if (newPassword is not null)
            change.NewPassword = newPassword.Ref;
        if (hardwareKey is not null)
            change.HardwareKey = hardwareKey;
        return (await PasswordChanged(new Request { ChangeVaultPassword = change }, ct).ConfigureAwait(false)).Vault;
    }

    /// <summary>KeePass databases (unlocked): cipher, KDF and the decryption time chosen, if any.</summary>
    public async Task<KdbxEncryption> GetKdbxEncryptionAsync(string vaultId, CancellationToken ct = default)
        => (await Run(new Request { GetKdbxEncryption = new() { VaultId = vaultId } }, Response.ResultOneofCase.KdbxEncryption, ct).ConfigureAwait(false)).KdbxEncryption;

    /// <summary>KeePassXC's basic mode: keeps the cipher and KDF, measures the rounds that take
    /// <paramref name="milliseconds"/> (100 to 5000) on this PC, and saves.</summary>
    public async Task<KdbxEncryption> SetKdbxDecryptionTimeAsync(string vaultId, uint milliseconds, CancellationToken ct = default)
        => (await Run(new Request { SetKdbxEncryption = new() { VaultId = vaultId, DecryptionTimeMs = milliseconds } }, Response.ResultOneofCase.KdbxEncryption, ct).ConfigureAwait(false)).KdbxEncryption;

    /// <summary>KeePassXC's advanced mode: exactly these settings, saved.</summary>
    public async Task<KdbxEncryption> SetKdbxEncryptionAsync(string vaultId, KdbxEncryption settings, CancellationToken ct = default)
        => (await Run(new Request { SetKdbxEncryption = new() { VaultId = vaultId, Settings = settings } }, Response.ResultOneofCase.KdbxEncryption, ct).ConfigureAwait(false)).KdbxEncryption;

    /// <summary>The rounds of <paramref name="kdf"/> that take <paramref name="milliseconds"/> on this PC.</summary>
    public async Task<ulong> BenchmarkKdbxKdfAsync(KdbxKdf kdf, uint memoryMib, uint parallelism, uint milliseconds, CancellationToken ct = default)
        => (await Run(new Request { BenchmarkKdbxKdf = new() { Kdf = kdf, MemoryMib = memoryMib, Parallelism = parallelism, DecryptionTimeMs = milliseconds } }, Response.ResultOneofCase.KdbxKdfBenchmark, ct).ConfigureAwait(false)).KdbxKdfBenchmark.Rounds;

    public Task<VaultInfo> UnlockWithPinAsync(string vaultId, SecureInputBuffer pin, CancellationToken ct = default)
        => Vault(new Request { UnlockVault = new() { VaultId = vaultId, Pin = pin.Ref } }, ct);

    public Task<VaultInfo> UnlockWithRecoveryKeyAsync(string vaultId, SecureInputBuffer key, bool requireSecureDesktop = false, CancellationToken ct = default)
        => Vault(new Request { UnlockVault = new() { VaultId = vaultId, RecoveryKey = key.Ref, RequireSecureDesktop = requireSecureDesktop } }, ct);

    public Task<VaultInfo> UnlockWithHelloAsync(string vaultId, nint hwnd, CancellationToken ct = default)
        => Vault(new Request { UnlockVault = new() { VaultId = vaultId, WindowsHello = true, Hwnd = (ulong)hwnd } }, ct);

    /// <summary>Locks one vault, or every vault when <paramref name="vaultId"/> is null.</summary>
    public Task LockAsync(string? vaultId = null, CancellationToken ct = default)
        => Ok(new Request { LockVault = new() { VaultId = vaultId ?? "" } }, ct);

    public Task CloseVaultAsync(string vaultId, CancellationToken ct = default)
        => Ok(new Request { CloseVault = new() { VaultId = vaultId } }, ct);

    public Task<VaultInfo> RenameVaultAsync(string vaultId, string name, CancellationToken ct = default)
        => Vault(new Request { RenameVault = new() { VaultId = vaultId, Name = name } }, ct);

    /// <summary>Changes a local vault's master password. A .pw0vault file also gets a new vault key: the answer
    /// carries its new recovery key (empty if it had none), and PIN, Windows Hello and hardware-key unlock
    /// are off on this device.</summary>
    public Task<PasswordChanged> ChangePasswordAsync(string vaultId, SecureInputBuffer newPassword, nint hwnd = 0, CancellationToken ct = default)
        => PasswordChanged(new Request { ChangeVaultPassword = new() { VaultId = vaultId, NewPassword = newPassword.Ref, Hwnd = (ulong)hwnd } }, ct);

    private async Task<PasswordChanged> PasswordChanged(Request request, CancellationToken ct)
        => (await Run(request, Response.ResultOneofCase.PasswordChanged, ct).ConfigureAwait(false)).PasswordChanged;

    public Task VerifyPasswordAsync(string vaultId, SecureInputBuffer password, bool requireSecureDesktop = false, CancellationToken ct = default)
        => Ok(new Request { VerifyPassword = new() { VaultId = vaultId, Password = password.Ref, RequireSecureDesktop = requireSecureDesktop } }, ct);

    public Task VerifyRecoveryKeyAsync(string vaultId, SecureInputBuffer recoveryKey, bool requireSecureDesktop = false, CancellationToken ct = default)
        => Ok(new Request { VerifyPassword = new() { VaultId = vaultId, RecoveryKey = recoveryKey.Ref, RequireSecureDesktop = requireSecureDesktop } }, ct);

    public async Task<string> RegenerateRecoveryKeyAsync(string vaultId, nint hwnd = 0, CancellationToken ct = default)
        => (await Run(new Request { RegenerateRecoveryKey = new() { VaultId = vaultId, Hwnd = (ulong)hwnd } }, Response.ResultOneofCase.RecoveryKey, ct).ConfigureAwait(false)).RecoveryKey.RecoveryKey_;

    public Task<VaultInfo> SetPinAsync(string vaultId, SecureInputBuffer pin, bool persist, CancellationToken ct = default)
        => Vault(new Request { SetPin = new() { VaultId = vaultId, Pin = pin.Ref, Persist = persist } }, ct);

    public Task<VaultInfo> DisablePinAsync(string vaultId, CancellationToken ct = default)
        => Vault(new Request { DisablePin = new() { VaultId = vaultId } }, ct);

    public Task<VaultInfo> SetHelloAsync(string vaultId, bool enable, nint hwnd, CancellationToken ct = default)
        => Vault(new Request { SetHello = new() { VaultId = vaultId, Enable = enable, Hwnd = (ulong)hwnd } }, ct);

    public async Task<HelloStatus> GetHelloStatusAsync(CancellationToken ct = default)
        => (await Run(new Request { HelloStatus = new() }, Response.ResultOneofCase.HelloStatus, ct).ConfigureAwait(false)).HelloStatus;

    public Task<VaultInfo> SyncAsync(string vaultId, CancellationToken ct = default)
        => Vault(new Request { SyncVault = new() { VaultId = vaultId } }, ct);

    // ---- website icons ----

    public async Task<IconList> GetIconsAsync(string vaultId, IEnumerable<string> domains, bool cachedOnly = false, CancellationToken ct = default)
    {
        var get = new GetIconsRequest { VaultId = vaultId, CachedOnly = cachedOnly };
        get.Domains.AddRange(domains);
        return (await Run(new Request { GetIcons = get }, Response.ResultOneofCase.IconList, ct).ConfigureAwait(false)).IconList;
    }

    public Task ClearIconCacheAsync(CancellationToken ct = default)
        => Ok(new Request { ClearIconCache = new() }, ct);

    // ---- SSH agent ----

    public async Task<SshAgentStatus> SetSshAgentAsync(bool enable, CancellationToken ct = default)
        => (await Run(new Request { SetSshAgent = new() { Enable = enable } }, Response.ResultOneofCase.SshAgentStatus, ct).ConfigureAwait(false)).SshAgentStatus;

    public async Task<SshAgentStatus> SshAgentStatusAsync(CancellationToken ct = default)
        => (await Run(new Request { SshAgentStatus = new() }, Response.ResultOneofCase.SshAgentStatus, ct).ConfigureAwait(false)).SshAgentStatus;

    /// <summary>With Windows Hello set up, approving shows the Hello prompt over <paramref name="hwnd"/> and completes once it is confirmed.</summary>
    public Task AnswerSshRequestAsync(string requestId, bool approve, uint rememberMinutes, nint hwnd, CancellationToken ct = default)
        => Ok(new Request { AnswerSshRequest = new() { RequestId = requestId, Approve = approve, RememberMinutes = rememberMinutes, Hwnd = (ulong)hwnd } }, ct);

    /// <summary>SECRET-BEARING: a new Ed25519 key for the item editor.</summary>
    /// <summary>
    /// Starts or stops serving the browser extension (through passw0rd-nmhost.exe at
    /// <paramref name="hostPath"/>), and updates the matching settings while running.
    /// </summary>
    public async Task<BrowserIntegrationStatus> SetBrowserIntegrationAsync(bool enabled, UriMatch defaultMatch, IEnumerable<IReadOnlyList<string>> equivalentDomains, string hostPath, uint clearClipboardAfterSeconds, CancellationToken ct = default)
    {
        var request = new SetBrowserIntegrationRequest { Enabled = enabled, DefaultUriMatch = defaultMatch, HostPath = hostPath, ClearClipboardAfterSeconds = clearClipboardAfterSeconds };
        foreach (var set in equivalentDomains)
            request.EquivalentDomains.Add(new EquivalentDomainSet { Domains = { set } });
        return (await Run(new Request { SetBrowserIntegration = request }, Response.ResultOneofCase.BrowserIntegrationStatus, ct).ConfigureAwait(false)).BrowserIntegrationStatus;
    }

    public async Task<BrowserIntegrationStatus> BrowserIntegrationStatusAsync(CancellationToken ct = default)
        => (await Run(new Request { BrowserIntegrationStatus = new() }, Response.ResultOneofCase.BrowserIntegrationStatus, ct).ConfigureAwait(false)).BrowserIntegrationStatus;

    public async Task<BrowserIntegrationStatus> RemovePairedBrowserAsync(string clientId, CancellationToken ct = default)
        => (await Run(new Request { RemovePairedBrowser = new() { ClientId = clientId } }, Response.ResultOneofCase.BrowserIntegrationStatus, ct).ConfigureAwait(false)).BrowserIntegrationStatus;

    /// <summary>With Windows Hello set up, approving shows the Hello prompt over <paramref name="hwnd"/> and completes once it is confirmed; cancelling it throws and leaves the browser unpaired.</summary>
    public Task AnswerBrowserPairingAsync(string requestId, bool approve, nint hwnd, CancellationToken ct = default)
        => Ok(new Request { AnswerBrowserPairing = new() { RequestId = requestId, Approve = approve, Hwnd = (ulong)hwnd } }, ct);

    /// <summary>Allows more browser fills (Windows Hello confirms over <paramref name="hwnd"/> when set up), or refuses the waiting fill.</summary>
    public Task AnswerBrowserFillLimitAsync(string requestId, bool allow, nint hwnd, CancellationToken ct = default)
        => Ok(new Request { AnswerBrowserFillLimit = new() { RequestId = requestId, Allow = allow, Hwnd = (ulong)hwnd } }, ct);

    /// <summary>Signs security settings with the Windows Hello key "Passw0rd settings" (shows the Hello prompt).</summary>
    public async Task<byte[]> SignSettingsAsync(byte[] data, CancellationToken ct = default)
        => (await Run(new Request { SignSettings = new() { Data = Google.Protobuf.ByteString.CopyFrom(data) } }, Response.ResultOneofCase.SettingsSignature, ct).ConfigureAwait(false)).SettingsSignature.Signature.ToByteArray();

    /// <summary>Checks a settings signature without any prompt.</summary>
    public async Task<SettingsTrust> VerifySettingsAsync(byte[] data, byte[] signature, CancellationToken ct = default)
        => (await Run(new Request { VerifySettings = new() { Data = Google.Protobuf.ByteString.CopyFrom(data), Signature = Google.Protobuf.ByteString.CopyFrom(signature) } }, Response.ResultOneofCase.SettingsCheck, ct).ConfigureAwait(false)).SettingsCheck.Trust;

    /// <summary>DLLs Windows refused to load into Passw0rd, read from its Code Integrity log now.</summary>
    public async Task<RefusedDllList> ListRefusedDllsAsync(CancellationToken ct = default)
        => (await Run(new Request { ListRefusedDlls = new() }, Response.ResultOneofCase.RefusedDllList, ct).ConfigureAwait(false)).RefusedDllList;

    /// <summary>Opens a web, email or Windows settings link through Explorer (Passw0rd can't start programs).</summary>
    public async Task OpenLinkAsync(string uri, CancellationToken ct = default)
        => await Ok(new Request { OpenLink = new() { Uri = uri } }, ct).ConfigureAwait(false);

    /// <summary>
    /// Asks Explorer to write the PC-wide hardening opt-outs with an elevated reg.exe. Returns once the
    /// request is made; the result shows in the registry.
    /// </summary>
    public async Task SetHardeningOptOutsAsync(uint mask, CancellationToken ct = default)
        => await Ok(new Request { SetHardeningOptOuts = new() { Mask = mask } }, ct).ConfigureAwait(false);

    public async Task<GeneratedSshKey> GenerateSshKeyAsync(string comment, CancellationToken ct = default)
        => (await Run(new Request { GenerateSshKey = new() { Comment = comment } }, Response.ResultOneofCase.GeneratedSshKey, ct).ConfigureAwait(false)).GeneratedSshKey;

    // ---- health ----

    public async Task<HealthReport> HealthReportAsync(string vaultId, bool checkExposed, bool checkTwoFactor, CancellationToken ct = default)
        => (await Run(new Request { HealthReport = new() { VaultId = vaultId, CheckExposed = checkExposed, CheckTwoFactor = checkTwoFactor } }, Response.ResultOneofCase.HealthReport, ct).ConfigureAwait(false)).HealthReport;

    public async Task<BreachReport> BreachReportAsync(string vaultId, string username, CancellationToken ct = default)
        => (await Run(new Request { BreachReport = new() { VaultId = vaultId, Username = username } }, Response.ResultOneofCase.BreachReport, ct).ConfigureAwait(false)).BreachReport;

    // ---- import / export ----

    public async Task<IReadOnlyList<ImportFormatInfo>> ListImportFormatsAsync(CancellationToken ct = default)
        => (await Run(new Request { ListImportFormats = new() }, Response.ResultOneofCase.ImportFormatList, ct).ConfigureAwait(false)).ImportFormatList.Formats;

    /// <summary>Imports a file the core reads itself. <paramref name="format"/> empty: recognized from the content.</summary>
    public async Task<ImportResult> ImportAsync(string vaultId, string path, string format, SecureInputBuffer? password, string? keyFilePath, string? folderId, CancellationToken ct = default)
    {
        var import = new ImportRequest { VaultId = vaultId, Path = path, Format = format, KeyFilePath = keyFilePath ?? "", FolderId = folderId ?? "" };
        if (password is not null)
            import.Password = password.Ref;
        return (await Run(new Request { Import = import }, Response.ResultOneofCase.ImportResult, ct).ConfigureAwait(false)).ImportResult;
    }

    /// <summary>Exports items (all but the trash when <paramref name="itemIds"/> is empty) to a file the core writes. With Windows Hello set up, it first asks Hello over <paramref name="hwnd"/>.</summary>
    public async Task<ExportResult> ExportAsync(string vaultId, string path, ExportFormat format, IEnumerable<string>? itemIds, SecureInputBuffer? password, string? keyFilePath, nint hwnd, CancellationToken ct = default)
    {
        var export = new ExportRequest { VaultId = vaultId, Path = path, Format = format, KeyFilePath = keyFilePath ?? "", Hwnd = (ulong)hwnd };
        if (itemIds is not null)
            export.ItemIds.AddRange(itemIds);
        if (password is not null)
            export.Password = password.Ref;
        return (await Run(new Request { Export = export }, Response.ResultOneofCase.ExportResult, ct).ConfigureAwait(false)).ExportResult;
    }

    /// <summary>Copies one item as Bitwarden JSON (a sensitive clipboard copy, cleared later).</summary>
    public Task CopyItemJsonAsync(string vaultId, string itemId, nint hwnd, uint clearAfterSeconds, CancellationToken ct = default)
        => Ok(new Request { CopyItemJson = new() { VaultId = vaultId, ItemId = itemId, Hwnd = (ulong)hwnd, ClearAfterSeconds = clearAfterSeconds } }, ct);

    /// <summary>Copies (or moves) items to another vault, with passkeys and attachments. With Windows Hello set up, it first asks Hello over <paramref name="hwnd"/>.</summary>
    public async Task<TransferResult> TransferItemsAsync(string sourceVaultId, IEnumerable<string> itemIds, string targetVaultId, string? targetFolderId, bool move, nint hwnd, CancellationToken ct = default)
    {
        var transfer = new TransferItemsRequest { SourceVaultId = sourceVaultId, TargetVaultId = targetVaultId, TargetFolderId = targetFolderId ?? "", Move = move, Hwnd = (ulong)hwnd };
        transfer.ItemIds.AddRange(itemIds);
        return (await Run(new Request { TransferItems = transfer }, Response.ResultOneofCase.TransferResult, ct).ConfigureAwait(false)).TransferResult;
    }

    /// <summary>
    /// Converts an unlocked vault (.pw0vault, .kdbx or Bitwarden personal items) into a new
    /// .pw0vault or .kdbx file and opens it unlocked. Never overwrites an existing file. With
    /// Windows Hello set up, it first asks Hello over <paramref name="hwnd"/>.
    /// </summary>
    public async Task<ConvertVaultResult> ConvertVaultAsync(
        string sourceVaultId,
        string path,
        string name,
        VaultFormat format,
        SecureInputBuffer? password,
        string? keyFilePath,
        HardwareKeyRef? hardwareKey,
        uint kdbxDecryptionTimeMs,
        ConvertOptions? options,
        nint hwnd,
        CancellationToken ct = default)
    {
        var convert = new ConvertVaultRequest
        {
            SourceVaultId = sourceVaultId,
            Path = path,
            Name = name ?? "",
            Format = format,
            KeyFilePath = keyFilePath ?? "",
            KdbxDecryptionTimeMs = kdbxDecryptionTimeMs,
            Hwnd = (ulong)hwnd,
        };
        if (password is not null)
            convert.Password = password.Ref;
        if (hardwareKey is not null)
            convert.HardwareKey = hardwareKey;
        if (options is not null)
            convert.Options = options;
        return (await Run(new Request { ConvertVault = convert }, Response.ResultOneofCase.ConvertVault, ct).ConfigureAwait(false)).ConvertVault;
    }

    // ---- items ----

    public async Task<ItemList> ListItemsAsync(string vaultId, ItemFilter? filter, string query, CancellationToken ct = default)
    {
        var request = new Request { ListItems = new() { VaultId = vaultId, Filter = filter, Query = query ?? "" } };
        return (await Run(request, Response.ResultOneofCase.ItemList, ct).ConfigureAwait(false)).ItemList;
    }

    public async Task<ItemDetail> GetItemAsync(string vaultId, string itemId, bool includeSecrets, CancellationToken ct = default)
    {
        var request = new Request { GetItem = new() { VaultId = vaultId, ItemId = itemId, IncludeSecrets = includeSecrets } };
        return (await Run(request, Response.ResultOneofCase.ItemDetail, ct).ConfigureAwait(false)).ItemDetail;
    }

    public async Task<ItemSummary> SaveItemAsync(string vaultId, Item item, bool keepBlankSecrets, CancellationToken ct = default)
    {
        var request = new Request { SaveItem = new() { VaultId = vaultId, Item = item, KeepBlankSecrets = keepBlankSecrets } };
        return (await Run(request, Response.ResultOneofCase.ItemSaved, ct).ConfigureAwait(false)).ItemSaved.Item;
    }

    /// <summary>
    /// <paramref name="replaceReferences"/>: in KeePass databases, deleting for good puts the values
    /// in place of other items' references to this one first (KeePassXC's "Overwrite").
    /// </summary>
    public Task DeleteItemAsync(string vaultId, string itemId, bool permanent, bool replaceReferences = false, CancellationToken ct = default)
        => Ok(new Request { DeleteItem = new() { VaultId = vaultId, ItemId = itemId, Permanent = permanent, ReplaceReferences = replaceReferences } }, ct);

    /// <summary>Names of the items that refer to this one by its UUID (KeePass databases only).</summary>
    public async Task<IReadOnlyList<string>> ListReferencesAsync(string vaultId, string itemId, CancellationToken ct = default)
        => (await Run(new Request { ListReferences = new() { VaultId = vaultId, ItemId = itemId } }, Response.ResultOneofCase.ItemReferences, ct).ConfigureAwait(false)).ItemReferences.Names;

    public Task RestoreItemAsync(string vaultId, string itemId, CancellationToken ct = default)
        => Ok(new Request { RestoreItem = new() { VaultId = vaultId, ItemId = itemId } }, ct);

    public Task EmptyTrashAsync(string vaultId, CancellationToken ct = default)
        => Ok(new Request { EmptyTrash = new() { VaultId = vaultId } }, ct);

    public Task SetFavoriteAsync(string vaultId, string itemId, bool favorite, CancellationToken ct = default)
        => Ok(new Request { SetFavorite = new() { VaultId = vaultId, ItemId = itemId, Favorite = favorite } }, ct);

    public async Task<Folder> SaveFolderAsync(string vaultId, Folder folder, CancellationToken ct = default)
        => (await Run(new Request { SaveFolder = new() { VaultId = vaultId, Folder = folder } }, Response.ResultOneofCase.FolderSaved, ct).ConfigureAwait(false)).FolderSaved.Folder;

    public Task DeleteFolderAsync(string vaultId, string folderId, CancellationToken ct = default)
        => Ok(new Request { DeleteFolder = new() { VaultId = vaultId, FolderId = folderId } }, ct);

    /// <summary>Returns a secret as a .NET string, for explicit "reveal" only. Prefer <see cref="CopyFieldAsync"/>.</summary>
    public async Task<string> RevealFieldAsync(string vaultId, string itemId, FieldRef field, CancellationToken ct = default)
    {
        var request = new Request { RevealField = new() { VaultId = vaultId, ItemId = itemId, Field = field } };
        return (await Run(request, Response.ResultOneofCase.RevealedField, ct).ConfigureAwait(false)).RevealedField.Value;
    }

    /// <summary>The core copies the value to the clipboard itself; it never reaches .NET.</summary>
    public Task CopyFieldAsync(string vaultId, string itemId, FieldRef field, nint hwnd, uint clearAfterSeconds, CancellationToken ct = default)
        => Ok(new Request { CopyField = new() { VaultId = vaultId, ItemId = itemId, Field = field, Hwnd = (ulong)hwnd, ClearAfterSeconds = clearAfterSeconds } }, ct);

    public Task CopyTextAsync(string text, nint hwnd, uint clearAfterSeconds, bool sensitive, CancellationToken ct = default)
        => Ok(new Request { CopyText = new() { Text = text, Hwnd = (ulong)hwnd, ClearAfterSeconds = clearAfterSeconds, Sensitive = sensitive } }, ct);

    public async Task<TotpCode> GetTotpAsync(string vaultId, string itemId, CancellationToken ct = default)
        => (await Run(new Request { GetTotp = new() { VaultId = vaultId, ItemId = itemId } }, Response.ResultOneofCase.Totp, ct).ConfigureAwait(false)).Totp;

    /// <summary>The core reads the file itself; its contents never pass through .NET.</summary>
    public async Task<ItemSummary> AddAttachmentAsync(string vaultId, string itemId, string path, CancellationToken ct = default)
        => (await Run(new Request { AddAttachment = new() { VaultId = vaultId, ItemId = itemId, Path = path } }, Response.ResultOneofCase.ItemSaved, ct).ConfigureAwait(false)).ItemSaved.Item;

    /// <summary>The core writes the attachment to <paramref name="path"/> itself.</summary>
    public Task ExportAttachmentAsync(string vaultId, string itemId, string attachmentId, string path, CancellationToken ct = default)
        => Ok(new Request { ExportAttachment = new() { VaultId = vaultId, ItemId = itemId, AttachmentId = attachmentId, Path = path } }, ct);

    public Task DeleteAttachmentAsync(string vaultId, string itemId, string attachmentId, CancellationToken ct = default)
        => Ok(new Request { DeleteAttachment = new() { VaultId = vaultId, ItemId = itemId, AttachmentId = attachmentId } }, ct);

    public Task ArchiveItemAsync(string vaultId, string itemId, bool archive, CancellationToken ct = default)
        => Ok(new Request { ArchiveItem = new() { VaultId = vaultId, ItemId = itemId, Archive = archive } }, ct);

    /// <summary>Moves a personal item into an organization (Bitwarden accounts).</summary>
    public async Task<ItemSummary> ShareItemAsync(string vaultId, string itemId, string organizationId, IEnumerable<string> collectionIds, CancellationToken ct = default)
    {
        var share = new ShareItemRequest { VaultId = vaultId, ItemId = itemId, OrganizationId = organizationId };
        share.CollectionIds.AddRange(collectionIds);
        return (await Run(new Request { ShareItem = share }, Response.ResultOneofCase.ItemSaved, ct).ConfigureAwait(false)).ItemSaved.Item;
    }

    public Task SetItemCollectionsAsync(string vaultId, string itemId, IEnumerable<string> collectionIds, CancellationToken ct = default)
    {
        var set = new SetItemCollectionsRequest { VaultId = vaultId, ItemId = itemId };
        set.CollectionIds.AddRange(collectionIds);
        return Ok(new Request { SetItemCollections = set }, ct);
    }

    // ---- Bitwarden accounts ----

    /// <summary>Starts a login. The master password is read from <paramref name="password"/> in the core.</summary>
    public async Task<BitwardenLoginResult> BitwardenLoginAsync(BitwardenEnvironment environment, string email, SecureInputBuffer password, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        var request = new Request { BitwardenLogin = new() { Environment = environment, Email = email, Password = password.Ref } };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    public async Task<BitwardenLoginResult> BitwardenTwoFactorAsync(string loginId, TwoFactorProvider provider, string token, bool remember, CancellationToken ct = default)
    {
        var request = new Request
        {
            BitwardenLoginContinue = new() { LoginId = loginId, TwoFactor = new() { Provider = provider, Token = token, Remember = remember } },
        };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    /// <summary>
    /// Answers two-step login with a security key or passkey. The core shows the Windows WebAuthn
    /// dialog owned by <paramref name="hwnd"/>; a cancelled dialog fails with <see cref="ErrorCode.Cancelled"/>.
    /// </summary>
    public async Task<BitwardenLoginResult> BitwardenWebAuthnAsync(string loginId, nint hwnd, bool remember, CancellationToken ct = default)
    {
        var request = new Request
        {
            BitwardenLoginContinue = new() { LoginId = loginId, Webauthn = new() { Hwnd = (ulong)hwnd, Remember = remember } },
        };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    public async Task<BitwardenLoginResult> BitwardenNewDeviceCodeAsync(string loginId, string code, CancellationToken ct = default)
    {
        var request = new Request { BitwardenLoginContinue = new() { LoginId = loginId, NewDeviceOtp = code } };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    /// <summary>E-mails the two-step login code, or (newDevice) a new new-device verification code.</summary>
    public Task BitwardenSendCodeAsync(string loginId, bool newDevice, CancellationToken ct = default)
        => Ok(new Request { BitwardenSendCode = new() { LoginId = loginId, NewDevice = newDevice } }, ct);

    public Task BitwardenCancelLoginAsync(string loginId, CancellationToken ct = default)
        => Ok(new Request { BitwardenCancelLogin = new() { LoginId = loginId } }, ct);

    public Task BitwardenLogoutAsync(string vaultId, CancellationToken ct = default)
        => Ok(new Request { BitwardenLogout = new() { VaultId = vaultId } }, ct);

    public async Task<BitwardenAccount> GetBitwardenAccountAsync(string vaultId, CancellationToken ct = default)
        => (await Run(new Request { BitwardenAccount = new() { VaultId = vaultId } }, Response.ResultOneofCase.BitwardenAccount, ct).ConfigureAwait(false)).BitwardenAccount;

    /// <summary>
    /// Changes the account's master password and/or KDF (<paramref name="kdf"/> set; pass the
    /// current password twice to change only the KDF). The server ends every session: the core
    /// logs the account out and reports it as a status event.
    /// </summary>
    public Task ChangeMasterPasswordAsync(string vaultId, SecureInputBuffer current, SecureInputBuffer newPassword, string hint, BitwardenKdf? kdf, CancellationToken ct = default)
        => Ok(new Request
        {
            ChangeMasterPassword = new()
            {
                VaultId = vaultId,
                CurrentPassword = current.Ref,
                NewPassword = newPassword.Ref,
                Hint = hint,
                Kdf = kdf,
            },
        }, ct);

    /// <summary>Ends every session of the account (this one too).</summary>
    public Task DeauthorizeSessionsAsync(string vaultId, SecureInputBuffer password, CancellationToken ct = default)
        => Ok(new Request { DeauthorizeSessions = new() { VaultId = vaultId, Password = password.Ref } }, ct);

    /// <summary>Deletes the account and all its data on the server.</summary>
    public Task DeleteAccountAsync(string vaultId, SecureInputBuffer password, CancellationToken ct = default)
        => Ok(new Request { DeleteAccount = new() { VaultId = vaultId, Password = password.Ref } }, ct);

    // ---- login with device ----

    /// <summary>Asks a device where the account is logged in to approve this login.</summary>
    public async Task<BitwardenLoginResult> BitwardenDeviceLoginAsync(BitwardenEnvironment environment, string email, CancellationToken ct = default)
    {
        var request = new Request { BitwardenDeviceLogin = new() { Environment = environment, Email = email } };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    /// <summary>
    /// Logs in with a passkey saved for the server. The core shows the Windows passkey dialog
    /// owned by <paramref name="hwnd"/>; a cancelled dialog fails with <see cref="ErrorCode.Cancelled"/>.
    /// The account comes back locked unless the passkey also unlocks the vault (PRF).
    /// </summary>
    public async Task<BitwardenLoginResult> BitwardenPasskeyLoginAsync(BitwardenEnvironment environment, nint hwnd, CancellationToken ct = default)
    {
        var request = new Request { BitwardenPasskeyLogin = new() { Environment = environment, Hwnd = (ulong)hwnd } };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    /// <summary>
    /// Waits (up to the request's lifetime) until the other device answers. End the wait with
    /// <see cref="BitwardenCancelLoginAsync"/>, which makes this call fail with Cancelled.
    /// </summary>
    public async Task<BitwardenLoginResult> BitwardenWaitForApprovalAsync(string loginId, CancellationToken ct = default)
    {
        var request = new Request { BitwardenLoginContinue = new() { LoginId = loginId, WaitForApproval = true } };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    // ---- single sign-on ----

    /// <summary>
    /// Starts single sign-on. An empty <paramref name="identifier"/> looks up the organization that
    /// claimed the domain of <paramref name="email"/>. The result's <c>Sso.Url</c> goes to the browser.
    /// </summary>
    public async Task<BitwardenLoginResult> BitwardenSsoLoginAsync(BitwardenEnvironment environment, string identifier, string email, CancellationToken ct = default)
    {
        var request = new Request { BitwardenSsoLogin = new() { Environment = environment, Identifier = identifier, Email = email } };
        return (await Run(request, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;
    }

    /// <summary>Waits until the browser comes back from the identity provider (or the login is cancelled).</summary>
    public Task<BitwardenLoginResult> BitwardenWaitForSsoAsync(string loginId, CancellationToken ct = default)
        => Continue(new() { LoginId = loginId, WaitForSso = true }, ct);

    /// <summary>A member single sign-on just created sets a master password (read from secure input in the core).</summary>
    public Task<BitwardenLoginResult> BitwardenSetPasswordAsync(string loginId, SecureInputBuffer password, string hint, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        return Continue(new() { LoginId = loginId, SetPassword = new() { Password = password.Ref, Hint = hint } }, ct);
    }

    /// <summary>Trusted devices: how this device gets the key; <paramref name="remember"/> trusts it afterwards.</summary>
    public Task<BitwardenLoginResult> BitwardenDeviceTrustAsync(string loginId, DeviceTrustMethod method, bool remember, CancellationToken ct = default)
        => Continue(new() { LoginId = loginId, DeviceTrust = new() { Method = method, Remember = remember } }, ct);

    public Task<BitwardenLoginResult> BitwardenConfirmKeyConnectorAsync(string loginId, CancellationToken ct = default)
        => Continue(new() { LoginId = loginId, ConfirmKeyConnector = true }, ct);

    private async Task<BitwardenLoginResult> Continue(BitwardenLoginContinueRequest answer, CancellationToken ct)
        => (await Run(new Request { BitwardenLoginContinue = answer }, Response.ResultOneofCase.BitwardenLogin, ct).ConfigureAwait(false)).BitwardenLogin;

    public async Task<LoginRequestList> ListLoginRequestsAsync(string vaultId, CancellationToken ct = default)
        => (await Run(new Request { ListLoginRequests = new() { VaultId = vaultId } }, Response.ResultOneofCase.LoginRequestList, ct).ConfigureAwait(false)).LoginRequestList;

    /// <summary>
    /// Whether a shown request is still waiting for an answer (another device may have answered
    /// it). Unlike listing, this keeps the shown requests' keys as they were shown.
    /// </summary>
    public async Task<bool> LoginRequestPendingAsync(string vaultId, string requestId, CancellationToken ct = default)
        => (await Run(new Request { ListLoginRequests = new() { VaultId = vaultId, CheckOnly = true } }, Response.ResultOneofCase.LoginRequestList, ct).ConfigureAwait(false))
            .LoginRequestList.Requests.Any(r => r.Id == requestId);

    /// <summary>With Windows Hello set up, approving first shows the Hello prompt over <paramref name="hwnd"/>.</summary>
    public Task AnswerLoginRequestAsync(string vaultId, string requestId, bool approve, nint hwnd, CancellationToken ct = default)
        => Ok(new Request { AnswerLoginRequest = new() { VaultId = vaultId, RequestId = requestId, Approve = approve, Hwnd = (ulong)hwnd } }, ct);

    // ---- Send ----

    public async Task<SendList> ListSendsAsync(string vaultId, CancellationToken ct = default)
        => (await Run(new Request { ListSends = new() { VaultId = vaultId } }, Response.ResultOneofCase.SendList, ct).ConfigureAwait(false)).SendList;

    /// <summary>SECRET-BEARING: the Send's text.</summary>
    public async Task<SendDetail> GetSendAsync(string vaultId, string sendId, CancellationToken ct = default)
        => (await Run(new Request { GetSend = new() { VaultId = vaultId, SendId = sendId } }, Response.ResultOneofCase.SendDetail, ct).ConfigureAwait(false)).SendDetail;

    /// <summary>Creates or updates a Send; <paramref name="password"/> sets or replaces its password.</summary>
    public async Task<SendSummary> SaveSendAsync(string vaultId, SendDraft draft, SecureInputBuffer? password, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(draft);
        draft.Password = password?.Ref;
        var request = new Request { SaveSend = new() { VaultId = vaultId, Send = draft } };
        return (await Run(request, Response.ResultOneofCase.SendSaved, ct).ConfigureAwait(false)).SendSaved.Send;
    }

    public Task DeleteSendAsync(string vaultId, string sendId, CancellationToken ct = default)
        => Ok(new Request { DeleteSend = new() { VaultId = vaultId, SendId = sendId } }, ct);

    public async Task<SendSummary> RemoveSendPasswordAsync(string vaultId, string sendId, CancellationToken ct = default)
        => (await Run(new Request { RemoveSendPassword = new() { VaultId = vaultId, SendId = sendId } }, Response.ResultOneofCase.SendSaved, ct).ConfigureAwait(false)).SendSaved.Send;

    /// <summary>The core copies the link itself: it carries the Send's key.</summary>
    public Task CopySendLinkAsync(string vaultId, string sendId, nint hwnd, uint clearAfterSeconds, CancellationToken ct = default)
        => Ok(new Request { CopySendLink = new() { VaultId = vaultId, SendId = sendId, Hwnd = (ulong)hwnd, ClearAfterSeconds = clearAfterSeconds } }, ct);

    /// <summary>Opens a Send link someone shared. SECRET-BEARING: the shared text.</summary>
    public async Task<ReceivedSend> OpenSendLinkAsync(string link, SecureInputBuffer? password, CancellationToken ct = default)
    {
        var request = new Request { OpenSendLink = new() { Link = link, Password = password?.Ref } };
        return (await Run(request, Response.ResultOneofCase.ReceivedSend, ct).ConfigureAwait(false)).ReceivedSend;
    }

    public Task SaveReceivedSendFileAsync(string receiptId, string path, CancellationToken ct = default)
        => Ok(new Request { SaveReceivedSendFile = new() { ReceiptId = receiptId, Path = path } }, ct);

    // ---- generator ----

    public async Task<Generated> GenerateAsync(GenerateRequest options, CancellationToken ct = default)
        => (await Run(new Request { Generate = options }, Response.ResultOneofCase.Generated, ct).ConfigureAwait(false)).Generated;

    public async Task<IReadOnlyList<GeneratorHistoryEntry>> GetGeneratorHistoryAsync(CancellationToken ct = default)
        => (await Run(new Request { GeneratorHistory = new() }, Response.ResultOneofCase.GeneratorHistory, ct).ConfigureAwait(false)).GeneratorHistory.Entries;

    public Task ClearGeneratorHistoryAsync(CancellationToken ct = default)
        => Ok(new Request { ClearGeneratorHistory = new() }, ct);

    // ---- passkey provider ----

    /// <summary>
    /// A request Windows sent to Passw0rd as a passkey provider. The core checks Windows'
    /// signature on it first and fails with PermissionDenied when it does not check out.
    /// </summary>
    public async Task<PasskeyRequest> PasskeyBeginAsync(PasskeyOperation operation, byte[] encodedRequest, byte[] signature, Guid transactionId, CancellationToken ct = default)
    {
        var request = new Request
        {
            PasskeyBegin = new()
            {
                Operation = operation,
                EncodedRequest = Google.Protobuf.ByteString.CopyFrom(encodedRequest),
                RequestSignature = Google.Protobuf.ByteString.CopyFrom(signature),
                TransactionId = transactionId.ToString("D"),
            },
        };
        return (await Run(request, Response.ResultOneofCase.PasskeyRequest, ct).ConfigureAwait(false)).PasskeyRequest;
    }

    /// <summary>The request's choices again (after the user unlocked a vault).</summary>
    public async Task<PasskeyRequest> PasskeyChoicesAsync(string requestId, CancellationToken ct = default)
        => (await Run(new Request { PasskeyChoices = new() { RequestId = requestId } }, Response.ResultOneofCase.PasskeyRequest, ct).ConfigureAwait(false)).PasskeyRequest;

    /// <summary>Windows Hello for the request, in a prompt owned by <paramref name="hwnd"/>.</summary>
    public async Task<PasskeyRequest> PasskeyVerifyUserAsync(string requestId, nint hwnd, CancellationToken ct = default)
        => (await Run(new Request { PasskeyVerifyUser = new() { RequestId = requestId, Hwnd = (ulong)hwnd } }, Response.ResultOneofCase.PasskeyRequest, ct).ConfigureAwait(false)).PasskeyRequest;

    /// <summary>Answers the request: the encoded response for Windows.</summary>
    public async Task<byte[]> PasskeyFinishAsync(string requestId, string vaultId, string itemId, string credentialId = "", CancellationToken ct = default)
    {
        var request = new Request { PasskeyFinish = new() { RequestId = requestId, VaultId = vaultId, ItemId = itemId, CredentialId = credentialId } };
        return (await Run(request, Response.ResultOneofCase.PasskeyResponse, ct).ConfigureAwait(false)).PasskeyResponse.EncodedResponse.ToByteArray();
    }

    public Task PasskeyCancelAsync(string requestId, CancellationToken ct = default)
        => Ok(new Request { PasskeyCancel = new() { RequestId = requestId } }, ct);

    public async Task<PasskeyProviderStatus> PasskeyProviderStatusAsync(CancellationToken ct = default)
        => (await Run(new Request { PasskeyProviderStatus = new() }, Response.ResultOneofCase.PasskeyProviderStatus, ct).ConfigureAwait(false)).PasskeyProviderStatus;

    /// <summary>Registers Passw0rd with Windows as a passkey provider, or removes it.</summary>
    public async Task<PasskeyProviderStatus> PasskeyProviderRegisterAsync(bool register, string lightLogo, string darkLogo, bool updateOnly = false, CancellationToken ct = default)
    {
        var request = new Request { PasskeyProviderRegister = new() { Register = register, LightLogo = lightLogo, DarkLogo = darkLogo, UpdateOnly = updateOnly } };
        return (await Run(request, Response.ResultOneofCase.PasskeyProviderStatus, ct).ConfigureAwait(false)).PasskeyProviderStatus;
    }

    /// <summary>Updates (or, when not <paramref name="enabled"/>, empties) Windows' passkey autofill list.</summary>
    public Task PasskeyAutofillAsync(bool enabled, CancellationToken ct = default)
        => Ok(new Request { PasskeyAutofill = new() { Enabled = enabled } }, ct);
}
