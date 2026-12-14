using Passw0rd.Core.Protocol;

namespace Passw0rd.Core.Tests;

/// <summary>
/// End-to-end tests of the C# ⇄ Rust bridge. The core is a process-wide singleton, so these run in
/// one non-parallel collection and share a single initialized client.
/// </summary>
[Collection(CoreTestGroup.Name)]
public sealed class CoreClientTests(CoreFixture fixture)
{
    private readonly CoreClient _core = fixture.Client;

    [Fact]
    public async Task Ping_round_trips_unicode_payload()
    {
        var response = await _core.PingAsync("pässw0rd ✓ 🔑", TestContext.Current.CancellationToken);
        Assert.Equal("pässw0rd ✓ 🔑", response.Payload);
    }

    [Fact]
    public async Task Core_info_reports_version_and_crypto_provider()
    {
        var info = await _core.GetCoreInfoAsync(TestContext.Current.CancellationToken);
        var expectedVersion = typeof(CoreClient).Assembly.GetName().Version?.ToString(3);
        Assert.Equal(expectedVersion, info.CoreVersion);
        Assert.Contains("aws-lc-rs", info.CryptoProviders);
        Assert.StartsWith("x86_64-windows", info.Target, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Refused_dlls_are_read_from_the_code_integrity_log()
    {
        // The test host has no signature policy, so the list is normally empty; reading the log
        // as a standard user must still work.
        var list = await _core.ListRefusedDllsAsync(TestContext.Current.CancellationToken);
        Assert.All(list.Dlls, d => Assert.True(d.Count > 0 && d.Path.Length > 0));
    }

    [Fact]
    public async Task Empty_request_is_an_invalid_argument_error()
    {
        var response = await _core.CallAsync(new Request(), TestContext.Current.CancellationToken);
        var ex = Assert.Throws<CoreException>(() => CoreClient.Expect(response, Response.ResultOneofCase.Ping));
        Assert.Equal(ErrorCode.InvalidArgument, ex.Code);
    }

    [Fact]
    public async Task Many_concurrent_calls_all_complete()
    {
        var calls = Enumerable.Range(0, 500)
            .Select(i => _core.PingAsync(i.ToString(System.Globalization.CultureInfo.InvariantCulture), TestContext.Current.CancellationToken))
            .ToArray();
        var results = await Task.WhenAll(calls);
        for (var i = 0; i < results.Length; i++)
            Assert.Equal(i.ToString(System.Globalization.CultureInfo.InvariantCulture), results[i].Payload);
    }

    [Fact]
    public void Second_initialize_is_rejected()
    {
        Assert.Throws<InvalidOperationException>(() => CoreClient.Initialize(new InitConfig()));
    }

    [Fact]
    public void Hardening_flags_match_the_core()
    {
        Assert.Equal(HardeningMeasures.Default, ProcessHardening.CoreDefault);
        // Requesting nothing applies nothing (the test host itself is never hardened).
        Assert.Equal(HardeningMeasures.None, ProcessHardening.Apply(HardeningMeasures.None));
    }
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class CoreTestGroup : ICollectionFixture<CoreFixture>
{
    public const string Name = "core";
}

public sealed class CoreFixture : IDisposable
{
    public CoreFixture()
    {
        Client = CoreClient.Initialize(new InitConfig
        {
            DataDir = Path.Combine(Path.GetTempPath(), "passw0rd-tests"),
            AppVersion = "tests",
            // Never the real TPM (wrong PINs count towards its lockout) or Windows Hello prompts.
            SoftwarePins = true,
            TestWithoutWindowsHello = true,
        }, evt => EventReceived?.Invoke(evt));
    }

    public CoreClient Client { get; }

    public event Action<Event>? EventReceived;

    public void Dispose() => Client.Dispose();
}
