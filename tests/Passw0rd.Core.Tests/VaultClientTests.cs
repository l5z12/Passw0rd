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
        var ex = await Assert.ThrowsAsync<CoreException>(() => _core.UnlockWithPasswordAsync(id, wrong, 0, ct));
        Assert.Equal(ErrorCode.AuthenticationFailed, ex.Code);

        var unlocked = await _core.UnlockWithPasswordAsync(id, password, 0, ct);
        Assert.True(unlocked.Unlocked);
        Assert.Equal(1u, unlocked.ItemCount);
        await _core.VerifyPasswordAsync(id, password, ct);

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

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }
}
