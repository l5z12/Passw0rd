using System.Runtime.CompilerServices;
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
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint AbiVersion();

    [LibraryImport(Lib, EntryPoint = "p0_hardening_default")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial uint HardeningDefault();

    [LibraryImport(Lib, EntryPoint = "p0_harden_process")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int HardenProcess(uint requested, out uint applied);

    [LibraryImport(Lib, EntryPoint = "p0_init")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Init(
        byte* cfg,
        nuint cfgLen,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, void> eventCb,
        nint eventCtx);

    [LibraryImport(Lib, EntryPoint = "p0_call")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Call(
        byte* req,
        nuint reqLen,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, void> completionCb,
        nint ctx);

    [LibraryImport(Lib, EntryPoint = "p0_shutdown")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int Shutdown();

    // ---- SecureInput ----

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_new")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong SecureInputNew();

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_push")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputPush(ulong id, ushort unit);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_pop")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputPop(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_clear")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputClear(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_len")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputLen(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_paste")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputPaste(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_equals")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputEquals(ulong a, ulong b);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_free")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputFree(ulong id);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_new_recovery")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial ulong SecureInputNewRecovery();

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_recovery_insert")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputRecoveryInsert(ulong id, uint group, uint pos, ushort unit);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_recovery_delete")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputRecoveryDelete(ulong id, uint group, uint pos, int forward);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_recovery_paste")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputRecoveryPaste(ulong id, uint startGroup);

    [LibraryImport(Lib, EntryPoint = "p0_secure_input_recovery_group")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    internal static partial int SecureInputRecoveryGroup(ulong id, uint group, int reveal, ushort* outUnits);
}
