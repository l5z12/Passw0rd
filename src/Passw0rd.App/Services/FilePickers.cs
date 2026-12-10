using Microsoft.Windows.Storage.Pickers;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Windows App SDK pickers: path-based, owned by the main window.</summary>
internal static class FilePickers
{
    public const string VaultExtension = ".pw0vault";
    public const string KeePassExtension = ".kdbx";

    public static async Task<string?> OpenVaultAsync()
    {
        var picker = new FileOpenPicker(App.Window.AppWindow.Id)
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            CommitButtonText = "Open vault",
        };
        picker.FileTypeFilter.Add(VaultExtension);
        picker.FileTypeFilter.Add(KeePassExtension);
        return (await picker.PickSingleFileAsync())?.Path;
    }

    public static async Task<string?> NewVaultAsync(string suggestedName)
    {
        var picker = new FileSavePicker(App.Window.AppWindow.Id)
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = suggestedName,
            DefaultFileExtension = VaultExtension,
            CommitButtonText = "Create",
        };
        picker.FileTypeChoices.Add("Passw0rd vault", [VaultExtension]);
        picker.FileTypeChoices.Add("KeePass database", [KeePassExtension]);
        return (await picker.PickSaveFileAsync())?.Path;
    }

    public static async Task<string?> NewVaultInFormatAsync(string suggestedName, VaultFormat format, string commitText = "Save")
    {
        var kdbx = format == VaultFormat.Kdbx;
        var ext = kdbx ? KeePassExtension : VaultExtension;
        var picker = new FileSavePicker(App.Window.AppWindow.Id)
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = SanitizeFileName(suggestedName, kdbx ? "Passwords" : "Passw0rd"),
            DefaultFileExtension = ext,
            CommitButtonText = commitText,
        };
        picker.FileTypeChoices.Add(kdbx ? "KeePass database" : "Passw0rd vault", [ext]);
        return (await picker.PickSaveFileAsync())?.Path;
    }

    private static string SanitizeFileName(string name, string fallback)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var cleaned = new string([.. name.Trim().Where(c => !invalid.Contains(c))]).TrimEnd('.', ' ');
        return cleaned.Length > 0 ? cleaned : fallback;
    }

    public static async Task<string?> OpenKeyFileAsync()
    {
        var picker = new FileOpenPicker(App.Window.AppWindow.Id) { CommitButtonText = "Use key file" };
        picker.FileTypeFilter.Add("*");
        return (await picker.PickSingleFileAsync())?.Path;
    }

    public static async Task<string?> NewKeyFileAsync(string suggestedName)
    {
        var picker = new FileSavePicker(App.Window.AppWindow.Id)
        {
            SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            SuggestedFileName = suggestedName,
            DefaultFileExtension = ".keyx",
            CommitButtonText = "Create key file",
        };
        picker.FileTypeChoices.Add("KeePass key file", [".keyx"]);
        return (await picker.PickSaveFileAsync())?.Path;
    }

    public static async Task<string?> OpenAnyFileAsync(string commitText = "Attach")
    {
        var picker = new FileOpenPicker(App.Window.AppWindow.Id) { CommitButtonText = commitText };
        picker.FileTypeFilter.Add("*");
        return (await picker.PickSingleFileAsync())?.Path;
    }

    public static async Task<string?> SaveFileAsync(string suggestedName)
    {
        var ext = Path.GetExtension(suggestedName);
        var picker = new FileSavePicker(App.Window.AppWindow.Id)
        {
            SuggestedFileName = Path.GetFileNameWithoutExtension(suggestedName),
        };
        picker.FileTypeChoices.Add(string.IsNullOrEmpty(ext) ? "File" : ext.TrimStart('.').ToUpperInvariant() + " file", [string.IsNullOrEmpty(ext) ? "." : ext]);
        return (await picker.PickSaveFileAsync())?.Path;
    }
}
