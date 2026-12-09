using Passw0rd.Core;

namespace Passw0rd.App.Services;

/// <summary>
/// Settings needed in <c>Main</c> before process hardening, read without WinRT or extra DLLs
/// (the image-load policy isn't on yet).
/// </summary>
internal static class EarlySettings
{
    /// <summary>Where an administrator turns hardening measures off for this PC (DWORD <c>DisabledHardening</c>).</summary>
    public const string PolicyKey = @"SOFTWARE\Policies\Passw0rd";

    /// <summary>The measures that may be turned off.</summary>
    public const HardeningMeasures Optional = HardeningMeasures.Default | HardeningMeasures.DynamicCode | HardeningMeasures.MicrosoftSignedDlls;

    /// <summary>
    /// Measures turned off for this PC. They live under HKLM\SOFTWARE\Policies, which only
    /// administrators can write, not in settings.json: another program running as the user could
    /// otherwise switch the protections off for the next start.
    /// </summary>
    public static HardeningMeasures DisabledHardening()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(PolicyKey);
            return key?.GetValue("DisabledHardening") is int mask
                ? (HardeningMeasures)(uint)mask & Optional
                : HardeningMeasures.None;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException)
        {
            return HardeningMeasures.None;
        }
    }
}
