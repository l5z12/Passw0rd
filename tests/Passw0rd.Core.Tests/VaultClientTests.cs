using Passw0rd.Core.Protocol;

namespace Passw0rd.Core.Tests;

[Collection(CoreTestGroup.Name)]
public sealed class VaultClientTests(CoreFixture fixture) : IDisposable
{
    private readonly CoreClient _core = fixture.Client;
    private readonly string _dir = Directory.CreateTempSubdirectory("pw0-net-").FullName;

    private static SecureInputBuffer Typed(string text)
    {
        var b = new SecureInputBuffer();
        foreach (var c in text)
            b.Append(c);
        return b;
    }

    [Fact]
    public void Secure_input_tracks_length_and_compares_in_the_core()
    {
        using var a = Typed("pässw0rd😀");
        Assert.Equal(9, a.Length);
        a.Backspace();
        Assert.Equal(8, a.Length);
        using var b = Typed("pässw0rd");
        Assert.True(a.SameTextAs(b));
        b.Append('x');
        Assert.False(a.SameTextAs(b));
        var changes = 0;
        b.Changed += (_, _) => changes++;
        b.Clear();
        Assert.Equal(1, changes);
        Assert.True(b.IsEmpty);
    }

    [Fact]
    public async Task Vault_round_trip_through_the_client()
    {
        var ct = TestContext.Current.CancellationToken;
        var path = Path.Combine(_dir, "Client.pw0vault");
        using var password = Typed("correct horse battery staple");
        var created = await _core.CreateLocalVaultAsync(path, "Client", password, ct);
        Assert.True(created.Vault.Unlocked);
        Assert.Equal(64, created.RecoveryKey.Length);
        var id = created.Vault.Id;

        var saved = await _core.SaveItemAsync(id, new Item
        {
            Name = "Example",
            Login = new Login { Username = "user", Password = "p@ss", Uris = { new LoginUri { Uri = "https://example.com" } } },
        }, keepBlankSecrets: false, ct);
        Assert.Equal("user", saved.Subtitle);

        var list = await _core.ListItemsAsync(id, null, "exam", ct);
        Assert.Single(list.Items);

        var redacted = await _core.GetItemAsync(id, saved.Id, includeSecrets: false, ct);
        Assert.Equal("", redacted.Item.Login.Password);
        Assert.Contains(FieldKind.Password, redacted.SecretFieldsPresent);
        Assert.Equal("p@ss", await _core.RevealFieldAsync(id, saved.Id, new FieldRef { Kind = FieldKind.Password }, ct));

        await _core.LockAsync(id, ct);
        using var wrong = Typed("nope");
        var ex = await Assert.ThrowsAsync<CoreException>(() => _core.UnlockWithPasswordAsync(id, wrong, 0, ct: ct));
        Assert.Equal(ErrorCode.AuthenticationFailed, ex.Code);
        ex = await Assert.ThrowsAsync<CoreException>(() => _core.UnlockWithPasswordAsync(id, password, 0, requireSecureDesktop: true, ct: ct));
        Assert.Equal(ErrorCode.InvalidArgument, ex.Code);

        var unlocked = await _core.UnlockWithPasswordAsync(id, password, 0, ct: ct);
        Assert.True(unlocked.Unlocked);
        Assert.True(unlocked.HasRecoveryKey);
        Assert.True(unlocked.CanVerifyPassword);
        Assert.Equal(1u, unlocked.ItemCount);
        await _core.VerifyPasswordAsync(id, password, ct: ct);
        ex = await Assert.ThrowsAsync<CoreException>(() => _core.VerifyPasswordAsync(id, password, requireSecureDesktop: true, ct: ct));
        Assert.Equal(ErrorCode.InvalidArgument, ex.Code);
        using var rk = Typed(created.RecoveryKey);
        await _core.VerifyRecoveryKeyAsync(id, rk, ct: ct);
        using (var groupedRk = SecureInputBuffer.CreateRecovery())
        {
            var g = 0;
            var p = 0;
            foreach (var c in created.RecoveryKey)
            {
                if (c == '-')
                    continue;
                var next = groupedRk.RecoveryInsert(g, p, char.ToLowerInvariant(c));
                Assert.True(next >= 0);
                g = next >> 8;
                p = next & 0xFF;
            }
            Assert.Equal(52, groupedRk.Length);
            Assert.Equal(4, groupedRk.RecoveryGroup(0));
            await _core.VerifyRecoveryKeyAsync(id, groupedRk, ct: ct);
        }
        ex = await Assert.ThrowsAsync<CoreException>(() => _core.VerifyRecoveryKeyAsync(id, rk, requireSecureDesktop: true, ct: ct));
        Assert.Equal(ErrorCode.InvalidArgument, ex.Code);
        var rotatedRk = await _core.RegenerateRecoveryKeyAsync(id, 0, ct);
        Assert.NotEqual(created.RecoveryKey, rotatedRk);
        using var newRk = Typed(rotatedRk);
        await _core.VerifyRecoveryKeyAsync(id, newRk, ct: ct);
        ex = await Assert.ThrowsAsync<CoreException>(() => _core.VerifyRecoveryKeyAsync(id, rk, ct: ct));
        Assert.Equal(ErrorCode.AuthenticationFailed, ex.Code);
        using var nextPassword = Typed("a fresh master password!");
        var changed = await _core.ChangePasswordAsync(id, nextPassword, 0, ct);
        Assert.NotEqual(rotatedRk, changed.RecoveryKey);
        await _core.VerifyPasswordAsync(id, nextPassword, ct: ct);

        var generated = await _core.GenerateAsync(new GenerateRequest
        {
            Passphrase = new PassphraseOptions { Words = 4, Separator = " ", Capitalize = true },
        }, ct);
        Assert.Equal(4, generated.Value.Split(' ').Length);

        await _core.CloseVaultAsync(id, ct);
    }

    [Fact]
    public async Task KeePass_encryption_settings_through_the_client()
    {
        var ct = TestContext.Current.CancellationToken;
        using var password = Typed("correct horse battery staple");
        var created = await _core.CreateKeePassDatabaseAsync(Path.Combine(_dir, "Client.kdbx"), "Client", password, null, null, decryptionTimeMs: 200, ct);
        var id = created.Vault.Id;

        var e = await _core.GetKdbxEncryptionAsync(id, ct);
        Assert.Equal(200u, e.DecryptionTimeMs);
        Assert.Equal(KdbxKdf.Argon2Id, e.Kdf);
        Assert.True(e.Rounds >= 1);

        e = await _core.SetKdbxEncryptionAsync(id, new KdbxEncryption { Cipher = KdbxCipher.Twofish, Kdf = KdbxKdf.Argon2D, Rounds = 2, MemoryMib = 16, Parallelism = 2, Compressed = true }, ct);
        Assert.Equal((KdbxCipher.Twofish, KdbxKdf.Argon2D, 0u), (e.Cipher, e.Kdf, e.DecryptionTimeMs));

        e = await _core.SetKdbxDecryptionTimeAsync(id, 150, ct);
        Assert.Equal((KdbxKdf.Argon2D, 16u, 150u), (e.Kdf, e.MemoryMib, e.DecryptionTimeMs));

        Assert.True(await _core.BenchmarkKdbxKdfAsync(KdbxKdf.Aes, 0, 0, 100, ct) > 1000);
        var ex = await Assert.ThrowsAsync<CoreException>(() => _core.SetKdbxDecryptionTimeAsync(id, 10, ct));
        Assert.Equal(ErrorCode.InvalidArgument, ex.Code);

        await _core.LockAsync(id, ct);
        ex = await Assert.ThrowsAsync<CoreException>(() => _core.GetKdbxEncryptionAsync(id, ct));
        Assert.Equal(ErrorCode.Locked, ex.Code);
        await _core.CloseVaultAsync(id, ct);
    }

    [Fact]
    public async Task Convert_vault_between_pw0vault_and_kdbx_through_the_client()
    {
        var ct = TestContext.Current.CancellationToken;
        using var srcPassword = Typed("source vault master password");
        var created = await _core.CreateLocalVaultAsync(Path.Combine(_dir, "Src.pw0vault"), "Source", srcPassword, ct);
        var srcId = created.Vault.Id;

        var folder = await _core.SaveFolderAsync(srcId, new Folder { Name = "Work" }, ct);
        await _core.SaveItemAsync(srcId, new Item
        {
            Name = "Portal",
            FolderId = folder.Id,
            Login = new Login { Username = "alice", Password = "secret!" },
        }, keepBlankSecrets: false, ct);
        var ssh = await _core.SaveItemAsync(srcId, new Item
        {
            Name = "Prod SSH",
            SshKey = new SshKey { PrivateKey = "PRIV", PublicKey = "ssh-ed25519 AAA" },
        }, keepBlankSecrets: false, ct);
        var trashed = await _core.SaveItemAsync(srcId, new Item
        {
            Name = "Deleted Note",
            SecureNote = new SecureNote(),
        }, keepBlankSecrets: false, ct);
        await _core.DeleteItemAsync(srcId, trashed.Id, permanent: false, ct: ct);

        // Convert .pw0vault -> .kdbx (include everything).
        var kdbxPath = Path.Combine(_dir, "Target.kdbx");
        using var kdbxPassword = Typed("target keepass master password");
        var toKdbx = await _core.ConvertVaultAsync(srcId, kdbxPath, "Converted KDBX", VaultFormat.Kdbx, kdbxPassword, null, null, 100, null, 0, ct);
        Assert.Equal(VaultKind.Kdbx, toKdbx.Vault.Kind);
        Assert.True(toKdbx.Vault.Unlocked);
        Assert.Empty(toKdbx.RecoveryKey);
        Assert.Equal(3u, toKdbx.Items);
        Assert.Equal(1u, toKdbx.Folders);
        Assert.Equal(0u, toKdbx.Skipped);

        var kdbxId = toKdbx.Vault.Id;
        var kdbxTrash = await _core.ListItemsAsync(kdbxId, new ItemFilter { Trash = true }, "", ct);
        Assert.Single(kdbxTrash.Items);

        // Existing target path is refused.
        var exists = await Assert.ThrowsAsync<CoreException>(() =>
            _core.ConvertVaultAsync(srcId, kdbxPath, "Dup", VaultFormat.Kdbx, kdbxPassword, null, null, 100, null, 0, ct));
        Assert.Equal(ErrorCode.AlreadyExists, exists.Code);

        // Convert .kdbx -> .pw0vault with Advanced exclusions.
        var pw0Path = Path.Combine(_dir, "Filtered.pw0vault");
        using var pw0Password = Typed("target pw0vault master password");
        var options = new ConvertOptions
        {
            ExcludeFolders = true,
            ExcludeTrash = true,
            ExcludeTypes = { ItemType.SshKey },
        };
        var toPw0 = await _core.ConvertVaultAsync(kdbxId, pw0Path, "Filtered", VaultFormat.Pw0Vault, pw0Password, null, null, 0, options, 0, ct);
        Assert.Equal(VaultKind.Local, toPw0.Vault.Kind);
        Assert.True(toPw0.Vault.Unlocked);
        Assert.Equal(64, toPw0.RecoveryKey.Length);
        Assert.Equal(1u, toPw0.Items);
        Assert.Equal(0u, toPw0.Folders);
        Assert.Equal(2u, toPw0.Skipped);
        Assert.NotEqual(ssh.Id, toPw0.Vault.Id);

        var filteredList = await _core.ListItemsAsync(toPw0.Vault.Id, new ItemFilter { All = true }, "", ct);
        Assert.Single(filteredList.Items);
        Assert.Equal("Portal", filteredList.Items[0].Name);
        Assert.Empty(filteredList.Folders);

        await _core.CloseVaultAsync(toPw0.Vault.Id, ct);
        await _core.CloseVaultAsync(kdbxId, ct);
        await _core.CloseVaultAsync(srcId, ct);
    }

    [Fact]
    public async Task Health_report_emits_progress_events()
    {
        var ct = TestContext.Current.CancellationToken;
        var path = Path.Combine(_dir, "HealthProgress.pw0vault");
        using var password = Typed("health progress test password");
        var created = await _core.CreateLocalVaultAsync(path, "Health", password, ct);
        var id = created.Vault.Id;

        await _core.SaveItemAsync(id, new Item
        {
            Name = "First",
            Login = new Login { Username = "u1", Password = "password", Uris = { new LoginUri { Uri = "http://first.example" } } },
        }, keepBlankSecrets: false, ct);
        await _core.SaveItemAsync(id, new Item
        {
            Name = "Second",
            Login = new Login { Username = "u2", Password = "correct-Horse-battery-staple-42!" },
        }, keepBlankSecrets: false, ct);

        var events = new System.Collections.Concurrent.ConcurrentQueue<HealthProgressEvent>();
        void Capture(Event evt)
        {
            if (evt.EventCase == Event.EventOneofCase.HealthProgress && evt.HealthProgress.VaultId == id)
                events.Enqueue(evt.HealthProgress);
        }

        fixture.EventReceived += Capture;
        try
        {
            var report = await _core.HealthReportAsync(id, checkExposed: false, checkTwoFactor: false, ct);
            Assert.Equal(2u, report.Checked);
            var list = events.ToArray();
            Assert.Contains(list, e => e.Stage == HealthCheckStage.ReadingVault);
            Assert.Contains(list, e => e.Stage == HealthCheckStage.AnalyzingPasswords && e.Completed == 2u && e.Total == 2u);
            Assert.DoesNotContain(list, e => e.Stage == HealthCheckStage.CheckingExpiry);

            // Adding an item with an expiry date includes the expiry stage.
            while (events.TryDequeue(out _)) { }
            await _core.SaveItemAsync(id, new Item
            {
                Name = "Expiring",
                ExpiryDate = DateTimeOffset.UtcNow.AddDays(5).ToUnixTimeMilliseconds(),
                Login = new Login { Username = "u3", Password = "another-Strong-password-99!" },
            }, keepBlankSecrets: false, ct);

            var secondReport = await _core.HealthReportAsync(id, checkExposed: false, checkTwoFactor: false, ct);
            Assert.Equal(1u, secondReport.Expiring);
            var secondList = events.ToArray();
            Assert.Contains(secondList, e => e.Stage == HealthCheckStage.AnalyzingPasswords && e.Completed == 3u && e.Total == 3u);
            Assert.Contains(secondList, e => e.Stage == HealthCheckStage.CheckingExpiry && e.Completed == 1u && e.Total == 1u);
        }
        finally
        {
            fixture.EventReceived -= Capture;
            await _core.CloseVaultAsync(id, ct);
        }
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }
}
