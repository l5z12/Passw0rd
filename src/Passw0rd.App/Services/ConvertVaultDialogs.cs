using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Controls;
using Passw0rd.App.Models;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Converts an unlocked vault (.pw0vault, .kdbx, or Bitwarden personal items) into a new
/// local vault file (.pw0vault or .kdbx). The original stays untouched on disk.</summary>
internal static class ConvertVaultDialogs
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

    private static Grid TwoColumnGrid(List<FrameworkElement> items)
    {
        var grid = new Grid { ColumnSpacing = 16, RowSpacing = 2 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var rows = (items.Count + 1) / 2;
        for (var r = 0; r < rows; r++)
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (var i = 0; i < items.Count; i++)
        {
            var element = items[i];
            Grid.SetRow(element, i / 2);
            Grid.SetColumn(element, i % 2);
            grid.Children.Add(element);
        }
        return grid;
    }

    private static CheckBox OptionCheck(string label, bool isChecked = true) => new()
    {
        Content = label,
        IsChecked = isChecked,
        MinWidth = 0,
    };

    private static string Count(uint n, string singular, string plural) => n == 1 ? $"1 {singular}" : $"{n} {plural}";

    /// <summary>Opens the Convert vault dialog for the currently unlocked vault.</summary>
    public static async Task ConvertAsync()
    {
        if (App.Vaults.Current is not { Unlocked: true } source)
            return;

        var isBitwarden = source.Kind == VaultKind.Bitwarden;
        var isKdbxSource = source.Kind == VaultKind.Kdbx;

        var title = source.Kind switch
        {
            VaultKind.Local => "Convert to a KeePass database",
            VaultKind.Kdbx => "Convert to a Passw0rd vault",
            _ => "Convert vault",
        };
        var intro = source.Kind switch
        {
            VaultKind.Local => $"Creates a new KeePass database (KDBX 4.1) from {source.Name}. Your original file stays on disk unchanged.",
            VaultKind.Kdbx => $"Creates a new Passw0rd vault (.pw0vault) from {source.Name}. Your original file stays on disk unchanged.",
            _ => $"Creates a new local vault from the personal items in {source.Name}. Organization items are not included; your Bitwarden account stays unchanged.",
        };

        var formatBox = new ComboBox
        {
            Header = "Format",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Visibility = isBitwarden ? Visibility.Visible : Visibility.Collapsed,
        };
        formatBox.Items.Add("Passw0rd vault (.pw0vault)");
        formatBox.Items.Add("KeePass database (.kdbx)");
        formatBox.SelectedIndex = 0;
        var formatNote = Text("", caption: true);
        formatNote.Visibility = isBitwarden ? Visibility.Visible : Visibility.Collapsed;

        VaultFormat TargetFormat() => source.Kind switch
        {
            VaultKind.Local => VaultFormat.Kdbx,
            VaultKind.Kdbx => VaultFormat.Pw0Vault,
            _ => formatBox.SelectedIndex == 1 ? VaultFormat.Kdbx : VaultFormat.Pw0Vault,
        };

        var nameBox = new TextBox { Text = source.Name };
        var password = new SecureInputBox { Header = "Master password" };
        var confirm = new SecureInputBox { Header = "Confirm master password", PlaceholderText = "Type it again" };
        password.Submitted += (_, _) => confirm.Focus(FocusState.Programmatic);

        var keyFile = new KeePassDialogs.KeyFilePicker(source.Name, offerKeep: false);
        var yubikey = KeePassDialogs.YubiKeyBox(offerKeep: false);
        var kdbxKeyPanel = new StackPanel { Spacing = 8 };
        kdbxKeyPanel.Children.Add(keyFile.Panel);
        kdbxKeyPanel.Children.Add(yubikey);
        kdbxKeyPanel.Children.Add(Text("All chosen unlock methods (password, key file, YubiKey) are needed to open the database. KeePass databases have no recovery key.", caption: true));

        var closeOriginal = new CheckBox
        {
            Content = "Close the original vault in Passw0rd after converting (the file stays on disk)",
            IsChecked = false,
            Visibility = isBitwarden ? Visibility.Collapsed : Visibility.Visible,
        };

        // ---- Advanced section (everything included by default) ----

        var includeFolders = OptionCheck("Folders");
        var includeArchived = OptionCheck("Archived items");
        var includeTrash = OptionCheck(isKdbxSource ? "Recycle bin" : "Trash");
        var includeAttachments = OptionCheck("Attachments");
        var includePasskeys = OptionCheck("Passkeys");
        var includeHistory = OptionCheck("Password history");

        var typeBoxes = new Dictionary<ItemType, CheckBox>();
        var typeElements = new List<FrameworkElement>(ItemTypes.All.Length);
        foreach (var type in ItemTypes.All)
        {
            var cb = OptionCheck(ItemTypes.PluralName(type));
            typeBoxes[type] = cb;
            typeElements.Add(cb);
        }

        var resolvePlaceholders = OptionCheck("Resolve KeePass field references and placeholders");
        var placeholdersPanel = new StackPanel
        {
            Spacing = 4,
            Visibility = isKdbxSource ? Visibility.Visible : Visibility.Collapsed,
        };
        placeholdersPanel.Children.Add(resolvePlaceholders);
        placeholdersPanel.Children.Add(Text("Replaces {REF:…} and placeholders with their values, since Passw0rd vaults do not evaluate them.", caption: true));

        var (decryptionSlider, decryptionView) = KeePassDialogs.DecryptionTimeSlider(KeePassDialogs.DefaultDecryptionMs);
        var kdbxDecryptionPanel = new StackPanel { Spacing = 4 };
        kdbxDecryptionPanel.Children.Add(decryptionView);
        kdbxDecryptionPanel.Children.Add(Text("How long opening the database takes on this PC. You can change the cipher and KDF later in Vault settings.", caption: true));

        var advancedSummary = Text("Everything included", caption: true);
        void UpdateAdvancedSummary()
        {
            var loginsOn = typeBoxes[ItemType.Login].IsChecked == true;
            includePasskeys.IsEnabled = loginsOn;

            var excluded = new List<string>();
            if (includeFolders.IsChecked != true) excluded.Add("folders");
            if (includeArchived.IsChecked != true) excluded.Add("archived");
            if (includeTrash.IsChecked != true) excluded.Add(isKdbxSource ? "recycle bin" : "trash");
            if (includeAttachments.IsChecked != true) excluded.Add("attachments");
            if (loginsOn && includePasskeys.IsChecked != true) excluded.Add("passkeys");
            if (includeHistory.IsChecked != true) excluded.Add("password history");
            var missingTypes = typeBoxes.Count(kv => kv.Value.IsChecked != true);
            if (missingTypes > 0)
                excluded.Add(missingTypes == 1 ? "1 item type" : $"{missingTypes} item types");
            if (isKdbxSource && resolvePlaceholders.IsChecked != true)
                excluded.Add("placeholder resolution");

            advancedSummary.Text = excluded.Count == 0
                ? "Everything included"
                : "Skipping " + string.Join(", ", excluded);
        }

        foreach (var cb in new[] { includeFolders, includeArchived, includeTrash, includeAttachments, includePasskeys, includeHistory, resolvePlaceholders }
            .Concat(typeBoxes.Values))
        {
            cb.Checked += (_, _) => UpdateAdvancedSummary();
            cb.Unchecked += (_, _) => UpdateAdvancedSummary();
        }

        var advancedBody = new StackPanel { Spacing = 10 };
        advancedBody.Children.Add(Text("Include", caption: true));
        advancedBody.Children.Add(TwoColumnGrid([includeFolders, includeArchived, includeTrash, includeAttachments, includePasskeys, includeHistory]));
        advancedBody.Children.Add(Text("Item types", caption: true));
        advancedBody.Children.Add(TwoColumnGrid(typeElements));
        advancedBody.Children.Add(placeholdersPanel);
        advancedBody.Children.Add(kdbxDecryptionPanel);

        var advancedHeader = new StackPanel { Spacing = 2 };
        advancedHeader.Children.Add(new TextBlock { Text = "Advanced" });
        advancedHeader.Children.Add(advancedSummary);
        var advancedExpander = new Expander
        {
            Header = advancedHeader,
            Content = advancedBody,
            IsExpanded = false,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
        };

        void UpdateFormat()
        {
            var kdbx = TargetFormat() == VaultFormat.Kdbx;
            nameBox.Header = kdbx ? "Database name" : "Vault name";
            password.PlaceholderText = kdbx
                ? "Optional if using a key file or YubiKey"
                : $"At least {SecureDialogs.MasterPasswordMinLength} characters";
            formatNote.Text = kdbx
                ? "Opens in KeePass, KeePassXC and their mobile ports. KeePass databases have no recovery key."
                : "Native Passw0rd format with recovery key, hardware key slots and optional PC TPM binding.";
            kdbxKeyPanel.Visibility = kdbxDecryptionPanel.Visibility = kdbx ? Visibility.Visible : Visibility.Collapsed;
        }
        formatBox.SelectionChanged += (_, _) => UpdateFormat();
        UpdateFormat();
        UpdateAdvancedSummary();

        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MinWidth = 440 };
        panel.Children.Add(Text(intro));
        if (isBitwarden)
        {
            panel.Children.Add(formatBox);
            panel.Children.Add(formatNote);
        }
        panel.Children.Add(nameBox);
        panel.Children.Add(password);
        panel.Children.Add(confirm);
        panel.Children.Add(kdbxKeyPanel);
        if (!isBitwarden)
            panel.Children.Add(closeOriginal);
        panel.Children.Add(advancedExpander);
        panel.Children.Add(await Dialogs.HelloNoteAsync("Convert…"));
        panel.Children.Add(progress);
        panel.Children.Add(error);

        var dialog = new ContentDialog
        {
            Title = title,
            Content = new ScrollViewer { Content = panel },
            PrimaryButtonText = "Convert…",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };

        ConvertVaultResult? result = null;
        VaultFormat convertedFormat = VaultFormat.Pw0Vault;
        var chosenSlot = 0;

        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                if (typeBoxes.Values.All(cb => cb.IsChecked != true))
                    throw new InvalidOperationException("Select at least one item type to include.");
                if (!password.Buffer.SameTextAs(confirm.Buffer))
                    throw new InvalidOperationException("The two passwords don't match.");

                var format = TargetFormat();
                var kdbx = format == VaultFormat.Kdbx;
                var slot = kdbx ? yubikey.SelectedIndex : 0;
                if (!kdbx)
                {
                    if (password.Length < SecureDialogs.MasterPasswordMinLength)
                        throw new InvalidOperationException($"Use at least {SecureDialogs.MasterPasswordMinLength} characters for the master password.");
                }
                else
                {
                    if (password.Length == 0 && keyFile.Path is null && slot == 0)
                        throw new InvalidOperationException("Enter a master password, or add a key file or a YubiKey.");
                    if (password.Length is > 0 and < SecureDialogs.MasterPasswordMinLength && keyFile.Path is null && slot == 0)
                        throw new InvalidOperationException($"Use at least {SecureDialogs.MasterPasswordMinLength} characters, or add a key file or a YubiKey.");
                }

                var suggested = string.IsNullOrWhiteSpace(nameBox.Text) ? source.Name : nameBox.Text;
                var beforePick = DateTime.UtcNow;
                var path = await FilePickers.NewVaultInFormatAsync(suggested, format, commitText: "Convert")
                    ?? throw new OperationCanceledException();
                // FileSavePicker can create a fresh 0-byte placeholder on Save; only remove it if
                // it was created during this pick so pre-existing 0-byte files are never deleted.
                if (File.Exists(path))
                {
                    var fileInfo = new FileInfo(path);
                    var cutoff = beforePick.AddSeconds(-2);
                    if (fileInfo.Length == 0 && fileInfo.CreationTimeUtc >= cutoff && fileInfo.LastWriteTimeUtc >= cutoff)
                        File.Delete(path);
                }
                if (File.Exists(path))
                    throw new InvalidOperationException("That file already exists. Choose a new file name so nothing is overwritten.");

                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;

                if (kdbx)
                    await keyFile.PrepareAsync();

                var options = new ConvertOptions
                {
                    ExcludeFolders = includeFolders.IsChecked != true,
                    ExcludeArchived = includeArchived.IsChecked != true,
                    ExcludeTrash = includeTrash.IsChecked != true,
                    ExcludeAttachments = includeAttachments.IsChecked != true,
                    ExcludePasskeys = includePasskeys.IsChecked != true,
                    ExcludePasswordHistory = includeHistory.IsChecked != true,
                    KeepKdbxPlaceholders = isKdbxSource && resolvePlaceholders.IsChecked != true,
                };
                foreach (var (type, cb) in typeBoxes)
                {
                    if (cb.IsChecked != true)
                        options.ExcludeTypes.Add(type);
                }

                convertedFormat = format;
                chosenSlot = slot;
                result = await App.Core.ConvertVaultAsync(
                    source.Id,
                    path,
                    nameBox.Text,
                    format,
                    password.Length > 0 ? password.Buffer : null,
                    kdbx ? keyFile.Path : null,
                    kdbx ? KeePassDialogs.Slot(slot) : null,
                    kdbx ? KeePassDialogs.Milliseconds(decryptionSlider) : 0,
                    options,
                    App.Window.Hwnd);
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

        if (await Dialogs.ShowAsync(dialog) != ContentDialogResult.Primary || result?.Vault is null)
            return;

        if (convertedFormat == VaultFormat.Kdbx)
            App.Settings.RememberKeePassKey(result.Vault.Path, keyFile.Path, chosenSlot);
        App.Vaults.AddLocal(result.Vault);

        if (!isBitwarden && closeOriginal.IsChecked == true)
        {
            try
            {
                await App.Vaults.CloseAsync(source.Id);
                App.Settings.ForgetVault(source.Path);
            }
            catch (CoreException ex)
            {
                await Dialogs.ErrorAsync("Converted, but couldn't close the original vault", ex);
            }
        }

        if (result.RecoveryKey.Length > 0)
            await SecureDialogs.ShowRecoveryKeyAsync(result.RecoveryKey);

        var summary = Count(result.Items, "item", "items") + " converted"
            + (result.Folders > 0 ? ", " + Count(result.Folders, "folder", "folders") : "")
            + (result.Skipped > 0 ? $" ({result.Skipped} left out)" : "")
            + $".\n\nSaved to {result.Vault.Path}.";
        if (result.Warnings.Count > 0)
            summary += "\n\n" + string.Join("\n", result.Warnings.Select(w => "• " + w));
        await Dialogs.InfoAsync("Vault converted", summary);
    }
}
