using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Passw0rd.Platform;

/// <summary>A request Windows sent to the passkey provider, copied out of the COM call.</summary>
public sealed record PasskeyCall(bool Create, nint CallerWindow, Guid TransactionId, byte[] Request, byte[] Signature);

/// <summary>Ends a passkey call with an HRESULT for Windows (see <see cref="PasskeyPlugin"/>).</summary>
public sealed class PasskeyCallException : Exception
{
    public PasskeyCallException(int hresult, string message) : base(message) => HResult = hresult;

    public PasskeyCallException() { }

    public PasskeyCallException(string message) : base(message) { }

    public PasskeyCallException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>Answers what Windows asks the passkey provider. Called on COM threads, never the UI thread.</summary>
public interface IPasskeyHandler
{
    /// <summary>Handles a request until the user answers: the encoded CTAP response, or a <see cref="PasskeyCallException"/>.</summary>
    byte[] Handle(PasskeyCall request);

    /// <summary>Windows gave up on a request (the browser tab closed, a timeout).</summary>
    void Cancel(Guid transactionId);

    /// <summary>Whether any vault is unlocked (Windows asks before offering autofill entries).</summary>
    bool IsUnlocked();
}

/// <summary>
/// Passw0rd's COM class object for Windows 11's passkey provider API (pluginauthenticator.h,
/// IPluginAuthenticator). Windows starts the packaged app with <c>-PluginActivated</c>, or finds
/// the running instance's registration, and calls it from its WebAuthn service. The class object
/// lives on its own multithreaded-apartment thread: the calls block until the user answers, so
/// they must never be dispatched to the UI thread.
/// </summary>
public static unsafe partial class PasskeyPlugin
{
    private const int S_OK = 0;
    private const int E_FAIL = unchecked((int)0x80004005);
    private const int E_INVALIDARG = unchecked((int)0x80070057);
    private const int E_POINTER = unchecked((int)0x80004003);
    public const int AccessDenied = unchecked((int)0x80070005);
    private const int CLASS_E_NOAGGREGATION = unchecked((int)0x80040110);
    /// <summary>HRESULT_FROM_WIN32(ERROR_BUSY): another request is in progress.</summary>
    private const int E_BUSY = unchecked((int)0x800700AA);
    /// <summary>The user cancelled.</summary>
    public const int Cancelled = unchecked((int)0x80090036);
    /// <summary>No passkey for the site.</summary>
    public const int NotFound = unchecked((int)0x80090011);
    /// <summary>The user already has a passkey the site excludes.</summary>
    public const int Exists = unchecked((int)0x8009000F);
    public const int NotSupported = unchecked((int)0x80090029);
    public const int Failed = E_FAIL;

    private const uint CLSCTX_LOCAL_SERVER = 4;
    private const uint REGCLS_MULTIPLEUSE = 1;
    private const uint COINIT_MULTITHREADED = 0;
    private const int RequestTypeCtap2Cbor = 1;

    private static readonly StrategyBasedComWrappers s_wrappers = new();
    private static IPasskeyHandler? s_handler;

    /// <summary>
    /// Developer diagnostics: one line per COM call and its HRESULT (never request contents).
    /// Set by debug builds only.
    /// </summary>
    public static Action<string>? Trace { get; set; }
    private static Thread? s_thread;
    private static readonly ManualResetEventSlim s_stop = new(false);
    private static int s_busy;

    /// <summary>
    /// Registers the class object for <paramref name="clsid"/> (any number of calls, one at a
    /// time). Returns the registration's HRESULT.
    /// </summary>
    public static int Start(Guid clsid, IPasskeyHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        if (s_thread is not null)
            return S_OK;
        s_handler = handler;
        var result = new TaskCompletionSource<int>();
        s_thread = new Thread(() =>
        {
            _ = CoInitializeEx(0, COINIT_MULTITHREADED);
            var factory = s_wrappers.GetOrCreateComInterfaceForObject(new ClassFactory(), CreateComInterfaceFlags.None);
            try
            {
                var hr = CoRegisterClassObject(in clsid, factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, out var cookie);
                Trace?.Invoke($"CoRegisterClassObject 0x{hr:X8}");
                result.SetResult(hr);
                if (hr < 0)
                    return;
                // The registration lasts while this thread keeps the multithreaded apartment alive.
                s_stop.Wait();
                _ = CoRevokeClassObject(cookie);
            }
            finally
            {
                Marshal.Release(factory);
            }
        })
        {
            IsBackground = true,
            Name = "Passkey provider",
        };
        s_thread.SetApartmentState(ApartmentState.MTA);
        s_thread.Start();
        return result.Task.GetAwaiter().GetResult();
    }

    /// <summary>Revokes the registration (at exit).</summary>
    public static void Stop() => s_stop.Set();

    private static byte[] Copy(byte* p, uint n) => p is null || n == 0 ? [] : new ReadOnlySpan<byte>(p, checked((int)n)).ToArray();

    private static int Run(bool create, OperationRequest* request, OperationResponse* response)
    {
        var hr = RunCore(create, request, response);
        Trace?.Invoke($"{(create ? "MakeCredential" : "GetAssertion")} -> 0x{hr:X8}");
        return hr;
    }

    private static int RunCore(bool create, OperationRequest* request, OperationResponse* response)
    {
        if (request is null || response is null)
            return E_POINTER;
        *response = default;
        if (request->RequestType != RequestTypeCtap2Cbor)
            return E_INVALIDARG;
        if (s_handler is not { } handler)
            return E_FAIL;
        if (Interlocked.Exchange(ref s_busy, 1) == 1)
            return E_BUSY;
        try
        {
            var call = new PasskeyCall(
                create,
                request->Window,
                request->TransactionId,
                Copy(request->EncodedRequest, request->EncodedRequestLength),
                Copy(request->Signature, request->SignatureLength));
            Trace?.Invoke($"{(create ? "MakeCredential" : "GetAssertion")} {call.TransactionId} window 0x{call.CallerWindow:X} request {call.Request.Length} B, signature {call.Signature.Length} B");
            var answer = handler.Handle(call);
            var buffer = (byte*)Marshal.AllocCoTaskMem(answer.Length);
            answer.CopyTo(new Span<byte>(buffer, answer.Length));
            response->EncodedResponse = buffer;
            response->EncodedResponseLength = (uint)answer.Length;
            return S_OK;
        }
        catch (PasskeyCallException ex)
        {
            Trace?.Invoke($"  {ex.Message}");
            return ex.HResult;
        }
#pragma warning disable CA1031 // Any failure must become an HRESULT: an exception must not cross the COM boundary.
        catch (Exception ex)
        {
            Trace?.Invoke($"  {ex.GetType().Name}: {ex.Message}");
            return E_FAIL;
        }
#pragma warning restore CA1031
        finally
        {
            Volatile.Write(ref s_busy, 0);
        }
    }

    // ---- pluginauthenticator.h ----

    [StructLayout(LayoutKind.Sequential)]
    internal struct OperationRequest
    {
        public nint Window;
        public Guid TransactionId;
        public uint SignatureLength;
        public byte* Signature;
        public int RequestType;
        public uint EncodedRequestLength;
        public byte* EncodedRequest;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct OperationResponse
    {
        public uint EncodedResponseLength;
        public byte* EncodedResponse;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct CancelRequest
    {
        public Guid TransactionId;
        public uint SignatureLength;
        public byte* Signature;
    }

    [GeneratedComInterface]
    [Guid("d26bcf6f-b54c-43ff-9f06-d5bf148625f7")]
    internal partial interface IPluginAuthenticator
    {
        [PreserveSig]
        int MakeCredential(OperationRequest* request, OperationResponse* response);

        [PreserveSig]
        int GetAssertion(OperationRequest* request, OperationResponse* response);

        [PreserveSig]
        int CancelOperation(CancelRequest* request);

        [PreserveSig]
        int GetLockStatus(int* lockStatus);
    }

    [GeneratedComInterface]
    [Guid("00000001-0000-0000-C000-000000000046")]
    internal partial interface IClassFactory
    {
        [PreserveSig]
        int CreateInstance(nint outer, Guid* iid, nint* result);

        [PreserveSig]
        int LockServer(int fLock);
    }

    [GeneratedComClass]
    internal sealed partial class Authenticator : IPluginAuthenticator
    {
        public int MakeCredential(OperationRequest* request, OperationResponse* response) => Run(true, request, response);

        public int GetAssertion(OperationRequest* request, OperationResponse* response) => Run(false, request, response);

        public int CancelOperation(CancelRequest* request)
        {
            if (request is null)
                return E_POINTER;
            Trace?.Invoke($"CancelOperation {request->TransactionId}");
            s_handler?.Cancel(request->TransactionId);
            return S_OK;
        }

        public int GetLockStatus(int* lockStatus)
        {
            if (lockStatus is null)
                return E_POINTER;
            // PLUGIN_LOCK_STATUS: 0 locked, 1 unlocked.
            *lockStatus = s_handler?.IsUnlocked() == true ? 1 : 0;
            Trace?.Invoke($"GetLockStatus -> {*lockStatus}");
            return S_OK;
        }
    }

    [GeneratedComClass]
    internal sealed partial class ClassFactory : IClassFactory
    {
        public int CreateInstance(nint outer, Guid* iid, nint* result)
        {
            if (result is null || iid is null)
                return E_POINTER;
            *result = 0;
            Trace?.Invoke($"CreateInstance {*iid}");
            if (outer != 0)
                return CLASS_E_NOAGGREGATION;
            var unknown = s_wrappers.GetOrCreateComInterfaceForObject(new Authenticator(), CreateComInterfaceFlags.None);
            try
            {
                return Marshal.QueryInterface(unknown, in *iid, out *result);
            }
            finally
            {
                Marshal.Release(unknown);
            }
        }

        public int LockServer(int fLock) => S_OK;
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(nint reserved, uint coInit);

    [LibraryImport("ole32.dll")]
    private static partial int CoRegisterClassObject(in Guid clsid, nint unknown, uint context, uint flags, out uint cookie);

    [LibraryImport("ole32.dll")]
    private static partial int CoRevokeClassObject(uint cookie);
}
