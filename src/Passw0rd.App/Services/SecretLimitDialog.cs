using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.Core;

namespace Passw0rd.App.Services;

/// <summary>
/// The copy and reveal limit: after secrets from many different items in a short time, the core
/// pauses until the user allows more here (confirmed with Windows Hello when it is set up). Another
/// program driving Passw0rd's window could press Copy item after item; it can't pass Hello.
/// </summary>
internal static class SecretLimitDialog
{
    private static readonly SemaphoreSlim s_one = new(1, 1);

    /// <summary>For <see cref="CoreClient.SecretLimitReached"/>: asks on the UI thread.</summary>
    public static Task<bool> AskAsync(string reason)
    {
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!App.Window.DispatcherQueue.TryEnqueue(async () =>
        {
            try
            {
                done.SetResult(await AskOnUiThreadAsync(reason));
            }
#pragma warning disable CA1031 // Any failure to ask (e.g. another dialog is open) means "not now".
            catch (Exception)
#pragma warning restore CA1031
            {
                done.SetResult(false);
            }
        }))
        {
            done.SetResult(false);
        }
        return done.Task;
    }

    private static async Task<bool> AskOnUiThreadAsync(string reason)
    {
        // Two copies at once share one question.
        await s_one.WaitAsync();
        try
        {
            var text = new StackPanel { Spacing = 12 };
            text.Children.Add(new TextBlock
            {
                Text = reason + " If you didn't do this, another program may be using Passw0rd's window: choose Not now and lock your vaults.",
                TextWrapping = TextWrapping.Wrap,
            });
            text.Children.Add(await Dialogs.HelloNoteAsync("Allow more"));
            var dialog = new ContentDialog
            {
                Title = "Allow more passwords?",
                Content = text,
                PrimaryButtonText = "Allow more",
                CloseButtonText = "Not now",
                DefaultButton = ContentDialogButton.Close,
            };
            if (await Dialogs.ShowAsync(dialog) != ContentDialogResult.Primary)
                return false;
            await App.Core.AllowMoreSecretsAsync(App.Window.Hwnd);
            return true;
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Not allowed", ex);
            return false;
        }
        finally
        {
            s_one.Release();
        }
    }
}
