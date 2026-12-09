using Microsoft.Win32;

namespace Passw0rd.App.Services;

/// <summary>
/// Starting Passw0rd when the user signs in: the package's startup task (packaged builds; the
/// user can also turn it off in Task Manager › Startup apps), or the HKCU Run key (unpackaged).
/// </summary>
internal static class StartupService
{
    public const string TaskId = "Passw0rdStartup";
    public const string StartupArgument = "--startup";

#if PASSW0RD_UNPACKAGED
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValue = "Passw0rd";

    public static Task<bool> IsEnabledAsync()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKey);
        return Task.FromResult(key?.GetValue(RunValue) is string);
    }

    /// <summary>Returns whether startup is now on (and why not, if the user or a policy blocks it).</summary>
    public static Task<(bool Enabled, string? Reason)> SetAsync(bool enable)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enable)
            key.SetValue(RunValue, $"\"{Environment.ProcessPath}\" {StartupArgument}");
        else
            key.DeleteValue(RunValue, throwOnMissingValue: false);
        return Task.FromResult<(bool, string?)>((enable, null));
    }
#else
    public static async Task<bool> IsEnabledAsync()
    {
        var task = await Windows.ApplicationModel.StartupTask.GetAsync(TaskId);
        return task.State is Windows.ApplicationModel.StartupTaskState.Enabled or Windows.ApplicationModel.StartupTaskState.EnabledByPolicy;
    }

    public static async Task<(bool Enabled, string? Reason)> SetAsync(bool enable)
    {
        var task = await Windows.ApplicationModel.StartupTask.GetAsync(TaskId);
        if (!enable)
        {
            task.Disable();
            return (false, null);
        }
        var state = await task.RequestEnableAsync();
        return state switch
        {
            Windows.ApplicationModel.StartupTaskState.Enabled or Windows.ApplicationModel.StartupTaskState.EnabledByPolicy => (true, null),
            Windows.ApplicationModel.StartupTaskState.DisabledByUser => (false, "Turned off in Task Manager › Startup apps. Turn it on there."),
            Windows.ApplicationModel.StartupTaskState.DisabledByPolicy => (false, "Your organization does not allow apps to start with Windows."),
            _ => (false, null),
        };
    }
#endif

    /// <summary>Whether this run was started at sign-in.</summary>
    public static bool StartedAtSignIn()
    {
        if (Environment.GetCommandLineArgs().Contains(StartupArgument))
            return true;
#if !PASSW0RD_UNPACKAGED
        try
        {
            return Microsoft.Windows.AppLifecycle.AppInstance.GetCurrent().GetActivatedEventArgs().Kind
                == Microsoft.Windows.AppLifecycle.ExtendedActivationKind.StartupTask;
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            return false;
        }
#else
        return false;
#endif
    }
}
