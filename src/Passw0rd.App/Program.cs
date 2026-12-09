using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;
using Passw0rd.Core;

namespace Passw0rd.App;

/// <summary>
/// Custom entry point. Order matters: exploit mitigations are applied before anything else loads,
/// then single-instance redirection, then XAML.
/// </summary>
public static partial class Program
{
    /// <summary>Mitigations that were actually applied to this process (shown on the About page).</summary>
    public static HardeningMeasures AppliedHardening { get; private set; }

    [STAThread]
    private static int Main(string[] args)
    {
#if DEBUG
        // Developer aid: a crash before App exists (its own handler writes the same file) still
        // leaves its exception. Release builds write nothing to disk.
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "passw0rd-crash.txt"), e.ExceptionObject.ToString()); }
            catch (IOException) { }
        };
#endif
        var requested = RequestedHardening();
        if (requested.HasFlag(HardeningMeasures.DynamicCode))
            ReserveDelegateThunks();
        AppliedHardening = ProcessHardening.Apply(requested);

        WinRT.ComWrappersSupport.InitializeComWrappers();

        if (RedirectedToExistingInstance())
            return 0;

        Application.Start(static init =>
        {
            var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
            SynchronizationContext.SetSynchronizationContext(context);
            _ = new App(); // Application.Current keeps the instance alive.
        });
        return 0;
    }

    private static HardeningMeasures RequestedHardening()
    {
        var requested = HardeningMeasures.Default;
        // Arbitrary Code Guard needs a process that never compiles code at run time: NativeAOT
        // (Release). A JIT build would stop working the moment ACG is on.
        // Likewise only NativeAOT can refuse unsigned DLLs: a JIT runtime maps the app's own
        // (unsigned) assemblies as images. passw0rd_core.dll is loaded already at this point.
        if (IsNativeAot())
            requested |= HardeningMeasures.DynamicCode | HardeningMeasures.MicrosoftSignedDlls;
        // Measures the user turned off in Settings (compatibility escape hatch, e.g. for ACG).
        requested &= ~Services.EarlySettings.DisabledHardening();
#if DEBUG
        // Debug builds keep the process and thread DACLs open so a debugger and tools like
        // Process Explorer can attach without elevation.
        requested &= ~(HardeningMeasures.ProcessDacl | HardeningMeasures.ThreadDacl);
        // PASSW0RD_HARDENING=<decimal mask> overrides the set, for bisecting compatibility issues.
        if (uint.TryParse(Environment.GetEnvironmentVariable("PASSW0RD_HARDENING"), out var mask))
            requested = (HardeningMeasures)mask;
#endif
        return requested;
    }

    /// <summary>
    /// Has NativeAOT map its pool of delegate thunks while that is still allowed. Under Arbitrary
    /// Code Guard the runtime cannot map new thunk pages, yet CsWinRT 2.x still calls
    /// <see cref="Marshal.GetFunctionPointerForDelegate{TDelegate}(TDelegate)"/> the first time it
    /// hands some boxed value types, arrays and delegates to WinRT. One mapping holds about 1,600
    /// thunks (measured with .NET 10) and CsWinRT caches each one it creates, so it needs a few dozen
    /// at most. Without this, the first such call throws PlatformNotSupportedException.
    /// </summary>
    /// <summary>
    /// Whether this is a NativeAOT build. <see cref="RuntimeFeature.IsDynamicCodeSupported"/> alone
    /// can't tell: <c>PublishAot</c> sets that switch to false in every build, so a Debug (JIT)
    /// build reports false as well, and ACG there stops the JIT (an OutOfMemoryException from the
    /// next method it compiles, before App exists). A JIT runtime always has coreclr.dll loaded;
    /// NativeAOT links its runtime into the exe.
    /// </summary>
    private static bool IsNativeAot() => !RuntimeFeature.IsDynamicCodeSupported && GetModuleHandleW("coreclr.dll") == 0;

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint GetModuleHandleW(string moduleName);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ReserveDelegateThunks()
    {
        ThunkProbe probe = static () => { };
        _ = Marshal.GetFunctionPointerForDelegate(probe);
        GC.KeepAlive(probe);
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ThunkProbe();

    private static bool RedirectedToExistingInstance()
    {
        var main = AppInstance.FindOrRegisterForKey("Passw0rd.Main");
        if (main.IsCurrent)
            return false;

        // Redirect on a worker thread while pumping COM on this STA thread (documented WinAppSDK pattern).
        var args = AppInstance.GetCurrent().GetActivatedEventArgs();
        using var done = new ManualResetEvent(false);
        _ = Task.Run(() =>
        {
            main.RedirectActivationToAsync(args).AsTask().Wait();
            done.Set();
        });
        _ = CoWaitForMultipleObjects(0, 0xFFFFFFFF, 1, [done.SafeWaitHandle.DangerousGetHandle()], out _);
        return true;
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoWaitForMultipleObjects(uint dwFlags, uint dwMilliseconds, uint nHandles, IntPtr[] pHandles, out uint dwIndex);
}
