using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;
using Passw0rd.App.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Import, export, and copying or moving items between vaults. Files are read and written by the core.</summary>
internal static class InterchangeDialogs
{
    private static TextBlock Text(string text, bool caption = false)
    {
        var t = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        if (caption)
        {
            t.Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"];
            t.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
        }
        return t;
    }

    /// <summary>A path box with a Browse button.</summary>
    private static (Grid Row, TextBox Box) PathRow(string header, Func<Task<string?>> pick)
    {
        var box = new TextBox { Header = header, IsReadOnly = true, PlaceholderText = "None" };
        var browse = new Button { Content = "Browse…", VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(8, 0, 0, 0) };
        browse.Click += async (_, _) =>
        {
            if (await pick() is { } p)
                box.Text = p;
        };
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.Children.Add(box);
        Grid.SetColumn(browse, 1);
        grid.Children.Add(browse);
        return (grid, box);
    }

    private static async Task<bool> RunAsync(string title, string confirm, StackPanel panel, Func<Task> action)
    {
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        panel.Children.Add(progress);
        panel.Children.Add(error);
        var dialog = new ContentDialog
        {
            Title = title,
            Content = new ScrollViewer { Content = panel },
            PrimaryButtonText = confirm,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                await action();
            }
            catch (Exception ex) when (ex is CoreException or InvalidOperationException or OperationCanceledException)
            {
                if (ex is not OperationCanceledException)
                {
                    error.Message = Dialogs.Describe(ex);
                    error.IsOpen = true;
                }
                args.Cancel = true;
            }
            finally
            {
                progress.Visibility = Visibility.Collapsed;
                dialog.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
    }

    private static async Task ShowWarningsAsync(string title, string summary, IEnumerable<string> warnings)
    {
        var list = warnings.ToList();
        if (list.Count == 0)
        {
            await Dialogs.InfoAsync(title, summary);
            return;
        }
        await Dialogs.InfoAsync(title, summary + "\n\n" + string.Join("\n", list.Select(w => "• " + w)));
    }

    /// <summary>Imports a file into the current (unlocked) vault.</summary>
    public static async Task ImportAsync()
    {
        if (App.Vaults.Current is not { Unlocked: true } vault)
            return;
        IReadOnlyList<ImportFormatInfo> formats;
        try
        {
            formats = await App.Core.ListImportFormatsAsync();
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't start the import", ex);
            return;
        }
        var formatBox = new ComboBox { Header = "Exported from", HorizontalAlignment = HorizontalAlignment.Stretch };
        formatBox.Items.Add("Recognize automatically");
        foreach (var f in formats)
            formatBox.Items.Add(f.Name);
        formatBox.SelectedIndex = 0;
        var (fileRow, fileBox) = PathRow("File", () => FilePickers.OpenAnyFileAsync("Import"));
        var password = new SecureInputBox { Header = "Password (password-protected exports and KeePass databases)" };
        var (keyRow, keyBox) = PathRow("KeePass key file", FilePickers.OpenKeyFileAsync);
        var panel = new StackPanel { Spacing = 12, MinWidth = 420 };
        panel.Children.Add(Text($"Items are added to {vault.Name}. KeePass databases (.kdbx) are recognized with their password and key file. Delete the export file afterwards: it holds your passwords unencrypted unless it was protected."));
        panel.Children.Add(formatBox);
        panel.Children.Add(fileRow);
        panel.Children.Add(password);
        panel.Children.Add(keyRow);

        ImportResult? result = null;
        if (!await RunAsync("Import", "Import", panel, async () =>
            {
                if (fileBox.Text.Length == 0)
                    throw new InvalidOperationException("Choose the file to import.");
                var format = formatBox.SelectedIndex > 0 ? formats[formatBox.SelectedIndex - 1].Id : "";
                result = await App.Core.ImportAsync(vault.Id, fileBox.Text, format, password.Length > 0 ? password.Buffer : null, keyBox.Text, null);
            }) || result is null)
            return;
        App.Vaults.NotifyContentChanged(vault.Id);
        await ShowWarningsAsync(
            "Import finished",
            $"{result.Items} items imported from {result.Format}" + (result.Folders > 0 ? $", {result.Folders} folders created." : "."),
            result.Warnings);
    }

    private sealed record ExportChoice(string Label, ExportFormat Format, string Extension, string FileType, bool NeedsPassword, string Note);

    private static readonly ExportChoice[] Choices =
    [
        new("Bitwarden JSON, protected by a password", ExportFormat.BitwardenJsonProtected, ".json", "Bitwarden export", true,
            "Opens in Bitwarden and Passw0rd with the password. Attachments are not included."),
        new("KeePass database (.kdbx)", ExportFormat.Kdbx, ".kdbx", "KeePass database", true,
            "Includes attachments and passkeys. Opens in KeePass, KeePassXC and Passw0rd."),
        new("Bitwarden JSON, unencrypted", ExportFormat.BitwardenJson, ".json", "Bitwarden export", false,
            "Anyone who gets the file can read every password in it."),
        new("CSV, unencrypted (logins and notes)", ExportFormat.BitwardenCsv, ".csv", "CSV file", false,
            "Anyone who gets the file can read every password in it. Other item types are left out."),
    ];

    /// <summary>Exports the current vault, or the given items.</summary>
    public static async Task ExportAsync(IReadOnlyList<string>? itemIds = null, string? what = null)
    {
        if (App.Vaults.Current is not { Unlocked: true } vault)
            return;
        var box = new ComboBox { Header = "Format", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (var c in Choices)
            box.Items.Add(c.Label);
        box.SelectedIndex = 0;
        var note = Text(Choices[0].Note, caption: true);
        var password = new SecureInputBox { Header = "Password for the export" };
        var confirm = new SecureInputBox { Header = "Confirm the password" };
        void Update()
        {
            var c = Choices[Math.Max(0, box.SelectedIndex)];
            note.Text = c.Note;
            password.Visibility = confirm.Visibility = c.NeedsPassword ? Visibility.Visible : Visibility.Collapsed;
        }
        box.SelectionChanged += (_, _) => Update();
        var panel = new StackPanel { Spacing = 12, MinWidth = 420 };
        panel.Children.Add(Text(what is null
            ? $"Export every item of {vault.Name} (not the trash)."
            : $"Export {what}."));
        if (vault.Kind == VaultKind.Bitwarden)
            panel.Children.Add(Text("Organization items are not included; an organization admin can export them.", caption: true));
        panel.Children.Add(box);
        panel.Children.Add(note);
        panel.Children.Add(password);
        panel.Children.Add(confirm);
        panel.Children.Add(await Dialogs.HelloNoteAsync("Export"));

        ExportResult? result = null;
        if (!await RunAsync("Export", "Export…", panel, async () =>
            {
                var c = Choices[Math.Max(0, box.SelectedIndex)];
                if (c.NeedsPassword)
                {
                    if (password.Length < 8)
                        throw new InvalidOperationException("Use at least 8 characters for the export password.");
                    if (!password.Buffer.SameTextAs(confirm.Buffer))
                        throw new InvalidOperationException("The two passwords don't match.");
                }
                var picker = new FileSavePicker(App.Window.AppWindow.Id)
                {
                    SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
                    SuggestedFileName = $"{vault.Name} export {DateTime.Now:yyyy-MM-dd}",
                    DefaultFileExtension = c.Extension,
                    CommitButtonText = "Export",
                };
                picker.FileTypeChoices.Add(c.FileType, [c.Extension]);
                var path = (await picker.PickSaveFileAsync())?.Path ?? throw new OperationCanceledException();
                result = await App.Core.ExportAsync(vault.Id, path, c.Format, itemIds, c.NeedsPassword ? password.Buffer : null, null, App.Window.Hwnd);
            }) || result is null)
            return;
        await ShowWarningsAsync("Export finished", $"{result.Items} items exported.", result.Warnings);
    }

    /// <summary>Copies or moves one item to another vault.</summary>
    public static async Task TransferAsync(string itemId, string itemName, bool move)
    {
        if (App.Vaults.Current is not { Unlocked: true } source)
            return;
        var targets = App.Vaults.Vaults.Where(v => v.Unlocked && v.Id != source.Id).ToList();
        if (targets.Count == 0)
        {
            await Dialogs.InfoAsync(move ? "Move to another vault" : "Copy to another vault", "Unlock the vault the item should go to first.");
            return;
        }
        var box = new ComboBox { Header = "Vault", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (var v in targets)
            box.Items.Add(v.Kind == VaultKind.Bitwarden ? $"{v.Name} (Bitwarden)" : v.Name);
        box.SelectedIndex = 0;
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(Text($"{(move ? "Move" : "Copy")} {itemName} with its passkeys and attachments. It goes into a folder of the same name, if the item is in one."));
        panel.Children.Add(box);
        panel.Children.Add(await Dialogs.HelloNoteAsync(move ? "Move" : "Copy"));
        TransferResult? result = null;
        if (!await RunAsync(move ? "Move to another vault" : "Copy to another vault", move ? "Move" : "Copy", panel, async () =>
            {
                result = await App.Core.TransferItemsAsync(source.Id, [itemId], targets[box.SelectedIndex].Id, null, move, App.Window.Hwnd);
            }) || result is null)
            return;
        App.Vaults.NotifyContentChanged(source.Id);
        App.Vaults.NotifyContentChanged(targets[box.SelectedIndex].Id);
        if (result.Warnings.Count > 0)
            await ShowWarningsAsync("Done", $"{result.Items} item(s) {(move ? "moved" : "copied")}.", result.Warnings);
    }
}
