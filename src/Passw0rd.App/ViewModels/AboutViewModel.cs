using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.ViewModels;

/// <summary>One process-hardening measure and whether it is active.</summary>
public sealed record HardeningRow(string Name, string Description, bool Applied)
{
    public string StateGlyph => Applied ? "\uE73E" : "\uE7BA";
}

/// <summary>One DLL Windows refused to load into Passw0rd.</summary>
public sealed record RefusedDllRow(string Path, string Details)
{
    public static RefusedDllRow From(RefusedDll dll)
    {
        var signer = dll.Unsigned ? "Not signed"
            : dll.Publisher.Length > 0 ? $"Signed by {dll.Publisher}"
            : "Signer unknown";
        var times = dll.Count == 1 ? "refused once" : string.Create(CultureInfo.CurrentCulture, $"refused {dll.Count} times");
        var last = DateTimeOffset.FromUnixTimeMilliseconds(dll.LastRefused).ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
        return new RefusedDllRow(dll.Path, $"{signer} · {times} · last {last}");
    }
}

public sealed partial class AboutViewModel : ObservableObject
{
    private static readonly (HardeningMeasures Flag, string Name, string Description)[] s_measures =
    [
        (HardeningMeasures.DllSearch, "No current-directory DLL loading", "The working directory is removed from the DLL search path"),
        (HardeningMeasures.SanitizePath, "Sanitized PATH", "DLLs are never resolved from user-writable PATH folders"),
        (HardeningMeasures.ImageLoad, "Image load policy", "No remote or low-integrity images; prefer System32"),
        (HardeningMeasures.ExtensionPoints, "Legacy extension points disabled", "AppInit DLLs, Winsock LSPs, global hooks"),
        (HardeningMeasures.StrictHandles, "Strict handle checks", "Invalid handle use terminates instead of failing silently"),
        (HardeningMeasures.SystemFontsOnly, "System fonts only", "Untrusted font files are never parsed"),
        (HardeningMeasures.ProcessDacl, "Protected process DACL", "Other processes cannot read or write this process's memory"),
        (HardeningMeasures.ThreadDacl, "Protected thread DACLs", "Other processes cannot pause Passw0rd's threads or read or change their registers"),
        (HardeningMeasures.NoHeapInReports, "No memory in crash reports", "Windows error reports leave out heap memory, where unlocked items live"),
        (HardeningMeasures.HeapTerminate, "Terminate on heap corruption", "Heap corruption ends the process immediately"),
        (HardeningMeasures.DynamicCode, "Arbitrary Code Guard", "No new executable code can be created in this process (NativeAOT builds)"),
        (HardeningMeasures.MicrosoftSignedDlls, "Only DLLs signed by Microsoft", "Other programs can't get their DLLs loaded into Passw0rd (NativeAOT builds)"),
        (HardeningMeasures.NoChildProcesses, "No child processes", "Passw0rd can't start programs; links open through Explorer"),
        (HardeningMeasures.RedirectionTrust, "Redirection guard", "Folder junctions made by other programs aren't followed"),
        (HardeningMeasures.SideChannel, "Side-channel isolation", "Own branch-prediction domain; memory pages never shared with other programs"),
    ];

    [ObservableProperty]
    public partial string AppVersion { get; set; } = typeof(App).Assembly.GetName().Version?.ToString() ?? "?";

    [ObservableProperty]
    public partial string CoreVersion { get; set; } = "…";

    [ObservableProperty]
    public partial string CoreTarget { get; set; } = "…";

    [ObservableProperty]
    public partial string CryptoProviders { get; set; } = "…";

    [ObservableProperty]
    public partial string PingLatency { get; set; } = "…";

    [ObservableProperty]
    public partial bool CaptureExcluded { get; set; }

    [ObservableProperty]
    public partial string MemoryLocking { get; set; } = "…";

    [ObservableProperty]
    public partial string? Error { get; set; }

    public ObservableCollection<HardeningRow> Hardening { get; } = [];

    /// <summary>DLLs Windows refused, read from its Code Integrity log only when asked.</summary>
    public ObservableCollection<RefusedDllRow> RefusedDlls { get; } = [];

    [ObservableProperty]
    public partial bool RefusedShown { get; set; }

    [ObservableProperty]
    public partial bool HasRefusedDlls { get; set; }

    [ObservableProperty]
    public partial string RefusedStatus { get; set; } = "";

    [RelayCommand]
    private async Task ShowRefusedDllsAsync()
    {
        RefusedShown = true;
        RefusedStatus = "Reading Windows' Code Integrity log…";
        RefusedDlls.Clear();
        HasRefusedDlls = false;
        try
        {
            var list = await App.Core.ListRefusedDllsAsync();
            foreach (var dll in list.Dlls)
                RefusedDlls.Add(RefusedDllRow.From(dll));
            HasRefusedDlls = RefusedDlls.Count > 0;
            RefusedStatus = HasRefusedDlls
                ? "Windows refused to load these DLLs into Passw0rd because Microsoft didn't sign them. They come from Windows' Code Integrity log, which keeps only its most recent entries; Passw0rd keeps no log of its own."
                : "Windows' Code Integrity log has no DLLs refused for Passw0rd. It keeps only its most recent entries.";
        }
        catch (CoreException ex)
        {
            RefusedStatus = ex.Message;
        }
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        Error = null;
        CaptureExcluded = App.Window?.CaptureExcluded ?? false;
        try
        {
            var info = await App.Core.GetCoreInfoAsync();
            CoreVersion = info.CoreVersion;
            CoreTarget = info.Target;
            CryptoProviders = string.Join(", ", info.CryptoProviders);
            MemoryLocking = info.MemoryLocking ? "Yes (never written to the page file)" : "No (keys may be paged out)";

            var applied = (HardeningMeasures)info.HardeningApplied;
            Hardening.Clear();
            foreach (var (flag, name, description) in s_measures)
                Hardening.Add(new HardeningRow(name, description, applied.HasFlag(flag)));

            var sw = Stopwatch.StartNew();
            _ = await App.Core.PingAsync("ping");
            sw.Stop();
            PingLatency = string.Create(CultureInfo.CurrentCulture, $"{sw.Elapsed.TotalMilliseconds:0.00} ms");
        }
        catch (CoreException ex)
        {
            Error = ex.Message;
        }
    }
}
