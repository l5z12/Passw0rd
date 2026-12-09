using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Passw0rd.App.Services;
using Passw0rd.App.ViewModels;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>
/// KeePass 2's "Insert field reference": picks another entry and one of its fields and puts
/// <c>{REF:&lt;field&gt;@I:&lt;uuid&gt;}</c> into a field of the item being edited. The entry is
/// named by its UUID, which stays right when titles change (KeePass's default).
/// </summary>
internal static class FieldReferenceDialog
{
    /// <summary>What a reference can show, with its letter in <c>{REF:…}</c>.</summary>
    private static readonly (string Label, char Code)[] Sources =
    [
        ("Title", 'T'),
        ("User name", 'U'),
        ("Password", 'P'),
        ("URL", 'A'),
        ("Notes", 'N'),
    ];

    public static async Task ShowAsync(ItemEditViewModel editor, string vaultId)
    {
        ItemList list;
        try
        {
            list = await App.Core.ListItemsAsync(vaultId, null, "");
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't list the items", ex);
            return;
        }
        // Only entries with a KeePass UUID can be named in a reference (every entry once saved).
        var entries = list.Items
            .Where(i => i.Id != editor.ItemId && UuidHex(i.Id) is not null)
            .OrderBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        if (entries.Count == 0)
        {
            await Dialogs.InfoAsync("Insert a field reference", "There are no other entries to refer to.");
            return;
        }
        var targets = editor.ReferenceTargets();

        var shown = new List<ItemSummary>(entries);
        var search = new TextBox { PlaceholderText = "Search entries", Header = "Entry" };
        var picker = new ListView
        {
            Height = 220,
            SelectionMode = ListViewSelectionMode.Single,
            BorderThickness = new Thickness(1),
            BorderBrush = (Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
            CornerRadius = new CornerRadius(4),
        };
        AutomationName(picker, "Entries");
        void Fill()
        {
            var q = search.Text.Trim();
            shown = [.. entries.Where(i => q.Length == 0
                || i.Name.Contains(q, StringComparison.CurrentCultureIgnoreCase)
                || i.Subtitle.Contains(q, StringComparison.CurrentCultureIgnoreCase))];
            // Plain strings: the list needs no template (and no reflection under NativeAOT).
            picker.ItemsSource = shown.Select(i => i.Subtitle.Length > 0 ? $"{i.Name}  ·  {i.Subtitle}" : i.Name).ToList();
            if (shown.Count > 0)
                picker.SelectedIndex = 0;
        }
        search.TextChanged += (_, _) => Fill();
        Fill();

        var field = new ComboBox { Header = "Field to show", HorizontalAlignment = HorizontalAlignment.Stretch, ItemsSource = Sources.Select(s => s.Label).ToList(), SelectedIndex = 2 };
        var target = new ComboBox { Header = "Put it in", HorizontalAlignment = HorizontalAlignment.Stretch, ItemsSource = targets.Select(t => t.Label).ToList(), SelectedIndex = 0 };
        // A password reference goes into the password field when there is one.
        var passwordTarget = targets.ToList().FindIndex(t => t.Label == "Password");
        if (passwordTarget >= 0)
            target.SelectedIndex = passwordTarget;
        var preview = new TextBlock
        {
            Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"],
            Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = true,
        };

        string? Reference()
        {
            if (picker.SelectedIndex < 0 || picker.SelectedIndex >= shown.Count || field.SelectedIndex < 0)
                return null;
            return $"{{REF:{Sources[field.SelectedIndex].Code}@I:{UuidHex(shown[picker.SelectedIndex].Id)}}}";
        }

        var dialog = new ContentDialog
        {
            Title = "Insert a field reference",
            PrimaryButtonText = "Insert",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        void Update()
        {
            var r = Reference();
            preview.Text = r is null
                ? "Choose an entry."
                : $"{r}\nThe field shows the other entry's current value; editing that entry updates it here.";
            dialog.IsPrimaryButtonEnabled = r is not null && target.SelectedIndex >= 0;
        }
        picker.SelectionChanged += (_, _) => Update();
        field.SelectionChanged += (_, _) => Update();
        target.SelectionChanged += (_, _) => Update();
        Update();

        var panel = new StackPanel { Spacing = 12, MinWidth = 360 };
        panel.Children.Add(search);
        panel.Children.Add(picker);
        panel.Children.Add(field);
        panel.Children.Add(target);
        panel.Children.Add(preview);
        dialog.Content = panel;
        search.Loaded += (_, _) => search.Focus(FocusState.Programmatic);

        if (await Dialogs.ShowAsync(dialog) != ContentDialogResult.Primary || Reference() is not { } reference || target.SelectedIndex < 0)
            return;
        targets[target.SelectedIndex].Put(reference);
    }

    /// <summary>An item id as the 32 hex digits a reference names it by; null if it isn't a UUID.</summary>
    private static string? UuidHex(string id)
    {
        var hex = id.Replace("-", "", StringComparison.Ordinal);
        return hex.Length == 32 && hex.All(Uri.IsHexDigit) ? hex.ToLowerInvariant() : null;
    }

    private static void AutomationName(DependencyObject element, string name) =>
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(element, name);
}
