using System.Runtime.InteropServices;
using Google.Protobuf;
using Passw0rd.Core.Interop;
using Passw0rd.Core.Protocol;

namespace Passw0rd.Core;

/// <summary>
/// Task-based client for the Rust core. There is exactly one core per process; create it with
/// <see cref="Initialize"/> and dispose it on shutdown (which zeroizes and drops all sessions).
/// </summary>
public sealed partial class CoreClient : IDisposable
{
    private static readonly Lock s_gate = new();
    private static CoreClient? s_current;

    private readonly Action<Event>? _onEvent;
    private GCHandle _self;
    private int _disposed;

    private CoreClient(Action<Event>? onEvent)
    {
        _onEvent = onEvent;
    }

    /// <summary>The initialized core, or <c>null</c> before <see cref="Initialize"/>.</summary>
    public static CoreClient? Current => Volatile.Read(ref s_current);

    /// <summary>
    /// Loads and starts the core. <paramref name="onEvent"/> is invoked on a core worker thread;
    /// marshal to the UI thread yourself.
    /// </summary>
    public static unsafe CoreClient Initialize(InitConfig config, Action<Event>? onEvent = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        lock (s_gate)
        {
            if (s_current is not null)
                throw new InvalidOperationException("The core is already initialized.");

            var abi = CoreNative.AbiVersion();
            if (abi != CoreNative.ExpectedAbiVersion)
                throw new CoreException($"passw0rd_core ABI {abi} does not match expected {CoreNative.ExpectedAbiVersion}.");

            var client = new CoreClient(onEvent);
            client._self = GCHandle.Alloc(client);
            var bytes = config.ToByteArray();
            CoreStatus status;
            fixed (byte* p = bytes)
            {
                status = (CoreStatus)CoreNative.Init(
                    p,
                    (nuint)bytes.Length,
                    onEvent is null ? null : &OnEvent,
                    GCHandle.ToIntPtr(client._self));
            }
            if (status != CoreStatus.Ok)
            {
                client._self.Free();
                throw new CoreException(status, "init");
            }
            s_current = client;
            return client;
        }
    }

    /// <summary>Sends a request and awaits the core's response. Error responses throw <see cref="CoreException"/>.</summary>
    public unsafe Task<Response> CallAsync(Request request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        var tcs = new TaskCompletionSource<Response>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handle = GCHandle.Alloc(tcs);
        var bytes = request.ToByteArray();
        CoreStatus status;
        fixed (byte* p = bytes)
        {
            status = (CoreStatus)CoreNative.Call(p, (nuint)bytes.Length, &OnComplete, GCHandle.ToIntPtr(handle));
        }
        if (status != CoreStatus.Ok)
        {
            // The core never invokes the callback when the call is rejected synchronously.
            handle.Free();
            return Task.FromException<Response>(new CoreException(status, request.OpCase.ToString()));
        }
        // The core does not support cancellation yet; stop waiting but let the callback free the handle.
        return cancellationToken.CanBeCanceled ? tcs.Task.WaitAsync(cancellationToken) : tcs.Task;
    }

    public async Task<PingResponse> PingAsync(string payload, CancellationToken cancellationToken = default)
    {
        var response = await CallAsync(new Request { Ping = new PingRequest { Payload = payload } }, cancellationToken).ConfigureAwait(false);
        return Expect(response, Response.ResultOneofCase.Ping).Ping;
    }

    public async Task<CoreInfo> GetCoreInfoAsync(CancellationToken cancellationToken = default)
    {
        var response = await CallAsync(new Request { GetCoreInfo = new GetCoreInfoRequest() }, cancellationToken).ConfigureAwait(false);
        return Expect(response, Response.ResultOneofCase.CoreInfo).CoreInfo;
    }

    /// <summary>Throws for error responses and for responses of an unexpected kind.</summary>
    public static Response Expect(Response response, Response.ResultOneofCase expected)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.ResultCase == Response.ResultOneofCase.Error)
            throw new CoreException(response.Error.Code, response.Error.Message);
        if (response.ResultCase != expected)
            throw new CoreException($"Core answered {response.ResultCase}, expected {expected}.");
        return response;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        lock (s_gate)
        {
            // Pending calls complete with CANCELLED from inside p0_shutdown.
            _ = CoreNative.Shutdown();
            if (_self.IsAllocated)
                _self.Free();
            if (ReferenceEquals(s_current, this))
                s_current = null;
        }
    }

    [UnmanagedCallersOnly]
    private static unsafe void OnComplete(nint ctx, byte* data, nuint len)
    {
        // Exceptions must never escape into native code.
        TaskCompletionSource<Response>? tcs = null;
        try
        {
            var handle = GCHandle.FromIntPtr(ctx);
            tcs = (TaskCompletionSource<Response>)handle.Target!;
            handle.Free();
            var response = Response.Parser.ParseFrom(new ReadOnlySpan<byte>(data, checked((int)len)));
            tcs.TrySetResult(response);
        }
#pragma warning disable CA1031 // Native callback: every failure is forwarded to the awaiting task.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            tcs?.TrySetException(ex);
        }
    }

    [UnmanagedCallersOnly]
    private static unsafe void OnEvent(nint ctx, byte* data, nuint len)
    {
        try
        {
            var client = (CoreClient)GCHandle.FromIntPtr(ctx).Target!;
            var evt = Event.Parser.ParseFrom(new ReadOnlySpan<byte>(data, checked((int)len)));
            client._onEvent?.Invoke(evt);
        }
#pragma warning disable CA1031 // Native callback: a faulty handler must not crash the core thread.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }
}
