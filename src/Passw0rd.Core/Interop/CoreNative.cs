using System.Runtime.InteropServices;

// passw0rd_core.dll is only ever loaded from the application directory (DLL-planting protection;
// this runs before process hardening has restricted the default search path).
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory)]

namespace Passw0rd.Core.Interop;

/// <summary>Raw C ABI of passw0rd_core.dll (core/crates/passw0rd-ffi/src/lib.rs).</summary>
internal static unsafe partial class CoreNative
{
    private const string Lib = "passw0rd_core";

    /// <summary>Must equal <c>P0_ABI_VERSION</c> in the Rust core.</summary>
    internal const uint ExpectedAbiVersion = 2;

    [LibraryImport(Lib, EntryPoint = "p0_abi_version")]
    internal static partial uint AbiVersion();

    [LibraryImport(Lib, EntryPoint = "p0_hardening_default")]
    internal static partial uint HardeningDefault();

    [LibraryImport(Lib, EntryPoint = "p0_harden_process")]
    internal static partial int HardenProcess(uint requested, uint* applied);

    [LibraryImport(Lib, EntryPoint = "p0_init")]
    internal static partial int Init(
        byte* cfg,
        nuint cfgLen,
        delegate* unmanaged<nint, byte*, nuint, void> eventCb,
        nint eventCtx);

    [LibraryImport(Lib, EntryPoint = "p0_call")]
    internal static partial int Call(
        byte* req,
        nuint reqLen,
        delegate* unmanaged<nint, byte*, nuint, void> completionCb,
        nint ctx);

    [LibraryImport(Lib, EntryPoint = "p0_shutdown")]
    internal static partial int Shutdown();

    // ---- SecureInput ----

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_new")]
    internal static partial ulong SecureInputNew();

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_push")]
    internal static partial int SecureInputPush(ulong id, ushort unit);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_pop")]
    internal static partial int SecureInputPop(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_clear")]
    internal static partial int SecureInputClear(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_len")]
    internal static partial int SecureInputLen(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_paste")]
    internal static partial int SecureInputPaste(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_equals")]
    internal static partial int SecureInputEquals(ulong a, ulong b);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_free")]
    internal static partial int SecureInputFree(ulong id);
}
