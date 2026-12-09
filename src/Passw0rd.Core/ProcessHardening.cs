using Passw0rd.Core.Interop;

namespace Passw0rd.Core;

/// <summary>Process-wide exploit mitigations. Bits mirror <c>passw0rd_win::hardening</c>.</summary>
[Flags]
#pragma warning disable CA1711 // "Flags" style enum name is intentional
public enum HardeningMeasures : uint
#pragma warning restore CA1711
{
    None = 0,
    DllSearch = 1 << 0,
    ImageLoad = 1 << 1,
    ExtensionPoints = 1 << 2,
    StrictHandles = 1 << 3,
    SystemFontsOnly = 1 << 4,
    DynamicCode = 1 << 5,
    ProcessDacl = 1 << 6,
    HeapTerminate = 1 << 7,

    /// <summary>
    /// PATH reduced to the Windows system directories (stands in for SetDefaultDllDirectories, which
    /// breaks WinUI's resource DLL loading).
    /// </summary>
    SanitizePath = 1 << 8,

    /// <summary>
    /// Only Microsoft-signed DLLs load from then on (blocks DLLs that other programs get loaded
    /// through per-user COM registrations or file-explorer add-ons). NativeAOT builds only.
    /// </summary>
    MicrosoftSignedDlls = 1 << 9,

    /// <summary>No child processes; links and the elevated reg.exe are started by Explorer instead.</summary>
    NoChildProcesses = 1 << 10,

    /// <summary>Don't follow junctions a non-administrator created (RedirectionGuard).</summary>
    RedirectionTrust = 1 << 11,

    /// <summary>Own branch-prediction security domain, no page combining with other programs.</summary>
    SideChannel = 1 << 12,

    /// <summary>
    /// Protected DACLs on every thread too: other programs can't suspend Passw0rd's threads or
    /// read or set their registers (which would let them run code inside it).
    /// </summary>
    ThreadDacl = 1 << 13,

    /// <summary>Windows' crash and hang reports leave out heap memory (decrypted items).</summary>
    NoHeapInReports = 1 << 14,

    /// <summary>The set applied first thing in <c>Main</c> (must equal the core's <c>DEFAULT</c>).</summary>
    Default = DllSearch | SanitizePath | ImageLoad | ExtensionPoints | StrictHandles | SystemFontsOnly | ProcessDacl | HeapTerminate
        | NoChildProcesses | RedirectionTrust | SideChannel | ThreadDacl | NoHeapInReports,
}

public static class ProcessHardening
{
    /// <summary>
    /// Applies the requested mitigations to the current process. Call first thing in <c>Main</c>,
    /// before other native libraries load. Returns the measures that were actually applied.
    /// </summary>
    public static unsafe HardeningMeasures Apply(HardeningMeasures requested)
    {
        uint applied = 0;
        var status = (CoreStatus)CoreNative.HardenProcess((uint)requested, &applied);
        return status == CoreStatus.Ok
            ? (HardeningMeasures)applied
            : throw new CoreException(status, "harden_process");
    }

    /// <summary>The default set as compiled into the native core.</summary>
    public static HardeningMeasures CoreDefault => (HardeningMeasures)CoreNative.HardeningDefault();
}
