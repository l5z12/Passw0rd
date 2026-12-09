using Microsoft.UI.Dispatching;
using Passw0rd.App.Views;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;
using Passw0rd.Platform;

namespace Passw0rd.App.Services;

/// <summary>
/// Passw0rd's side of Windows' passkey provider calls (<see cref="PasskeyPlugin"/>): the core
/// checks Windows' signature on each request and decodes it, the passkey window shows it over the
/// browser, and the COM call waits until the user answers.
/// </summary>
internal sealed class PasskeyBroker : IPasskeyHandler
{
    /// <summary>Passw0rd's passkey provider class ID (also in Package.appxmanifest and the core).</summary>
    public static readonly Guid Clsid = new("3bfe794c-2e8f-4943-98a4-54b261c26783");

    private readonly DispatcherQueue _ui;
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private PasskeySession? _current;

    public PasskeyBroker(DispatcherQueue ui) => _ui = ui;

    /// <summary>Raised on the UI thread when a request ends, however it ended.</summary>
    public event EventHandler? RequestEnded;

    /// <summary>Requests wait for this: the vault list must be loaded first.</summary>
    public void MarkReady() => _ready.TrySetResult();

    public byte[] Handle(PasskeyCall request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!_ready.Task.Wait(TimeSpan.FromSeconds(60)))
            throw new PasskeyCallException(PasskeyPlugin.Failed, "Passw0rd did not start in time.");
        PasskeyRequest begun;
        try
        {
            var operation = request.Create ? PasskeyOperation.Create : PasskeyOperation.SignIn;
            begun = App.Core.PasskeyBeginAsync(operation, request.Request, request.Signature, request.TransactionId).GetAwaiter().GetResult();
        }
        catch (CoreException ex)
        {
            throw new PasskeyCallException(
                ex.Code switch
                {
                    ErrorCode.PermissionDenied => PasskeyPlugin.AccessDenied,
                    ErrorCode.Unsupported => PasskeyPlugin.NotSupported,
                    _ => PasskeyPlugin.Failed,
                },
                ex.Message);
        }
        var session = new PasskeySession(request, begun);
        _current = session;
        try
        {
            if (!_ui.TryEnqueue(() => PasskeyWindow.Open(session)))
                throw new PasskeyCallException(PasskeyPlugin.Failed, "The passkey window could not open.");
            return session.Result.GetAwaiter().GetResult();
        }
        finally
        {
            _current = null;
            _ui.TryEnqueue(() => RequestEnded?.Invoke(this, EventArgs.Empty));
        }
    }

    public void Cancel(Guid transactionId)
    {
        if (_current is { } session && session.TransactionId == transactionId)
            _ui.TryEnqueue(session.Cancel);
    }

    public bool IsUnlocked()
    {
        try
        {
            return App.Core.ListVaultsAsync().GetAwaiter().GetResult().Any(v => v.Unlocked);
        }
        catch (CoreException)
        {
            return false;
        }
    }
}

/// <summary>One request from Windows: what it asks for, and how it ends.</summary>
internal sealed class PasskeySession(PasskeyCall call, PasskeyRequest request)
{
    private readonly TaskCompletionSource<byte[]> _result = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public PasskeyCall Call { get; } = call;

    /// <summary>The request as the core last described it (choices, user verified).</summary>
    public PasskeyRequest Request { get; set; } = request;

    public Guid TransactionId => Call.TransactionId;

    public bool IsCreate => Request.Operation == PasskeyOperation.Create;

    public Task<byte[]> Result => _result.Task;

    public bool IsEnded => _result.Task.IsCompleted;

    /// <summary>Raised once, when the request is answered, refused or cancelled.</summary>
    public event EventHandler? Ended;

    public void Complete(byte[] response)
    {
        if (_result.TrySetResult(response))
            Ended?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Ends the request with an HRESULT for Windows (see <see cref="PasskeyPlugin"/>).</summary>
    public void Fail(int hresult, string message)
    {
        if (!_result.TrySetException(new PasskeyCallException(hresult, message)))
            return;
        _ = CancelInCoreAsync();
        Ended?.Invoke(this, EventArgs.Empty);
    }

    public void Cancel() => Fail(PasskeyPlugin.Cancelled, "Cancelled.");

    private async Task CancelInCoreAsync()
    {
        try
        {
            await App.Core.PasskeyCancelAsync(Request.RequestId);
        }
        catch (CoreException)
        {
            // The core drops requests on its own after their lifetime.
        }
    }
}
