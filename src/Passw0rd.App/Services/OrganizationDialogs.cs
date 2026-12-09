using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Models;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>Picks an organization and the collections an item belongs to (Bitwarden accounts).</summary>
internal static class OrganizationDialogs
{
    public sealed record Choice(string OrganizationId, IReadOnlyList<string> CollectionIds);

    /// <param name="organizationId">Fixed organization (editing collections), or null to choose one.</param>
    public static async Task<Choice?> PickAsync(
        VaultContext context, string title, string explanation, string confirm, string? organizationId, IReadOnlyCollection<string> selected)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(selected);
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(new TextBlock
        {
            Text = explanation,
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
        });

        var orgs = context.Organizations.Where(o => organizationId is null || o.Id == organizationId).ToList();
        if (orgs.Count == 0)
        {
            await Dialogs.ErrorAsync(title, new InvalidOperationException("This account doesn't belong to an organization."));
            return null;
        }
        var orgBox = new ComboBox
        {
            Header = "Organization",
            ItemsSource = orgs.Select(o => o.Name).ToList(),
            SelectedIndex = 0,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            IsEnabled = organizationId is null && orgs.Count > 1,
        };
        panel.Children.Add(orgBox);
        panel.Children.Add(new TextBlock { Text = "Collections", Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"] });
        var checks = new StackPanel { Spacing = 4 };
        panel.Children.Add(new ScrollViewer { Content = checks, MaxHeight = 280 });
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        panel.Children.Add(error);

        void Fill()
        {
            checks.Children.Clear();
            var org = orgs[Math.Max(0, orgBox.SelectedIndex)];
            var writable = context.WritableCollections(org.Id).ToList();
            foreach (var c in writable)
            {
                checks.Children.Add(new CheckBox
                {
                    Content = c.Name,
                    Tag = c.Id,
                    IsChecked = selected.Contains(c.Id) || writable.Count == 1,
                });
            }
            if (writable.Count == 0)
                checks.Children.Add(new TextBlock { Text = "You can't add items to any collection of this organization.", TextWrapping = TextWrapping.Wrap });
        }
        orgBox.SelectionChanged += (_, _) => Fill();
        Fill();

        var dialog = new ContentDialog
        {
            Title = title,
            Content = panel,
            PrimaryButtonText = confirm,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        Choice? result = null;
        dialog.PrimaryButtonClick += (_, args) =>
        {
            var ids = checks.Children.OfType<CheckBox>().Where(c => c.IsChecked == true).Select(c => (string)c.Tag).ToList();
            if (ids.Count == 0)
            {
                error.Message = "Choose at least one collection.";
                error.IsOpen = true;
                args.Cancel = true;
                return;
            }
            result = new Choice(orgs[Math.Max(0, orgBox.SelectedIndex)].Id, ids);
        };
        return await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary ? result : null;
    }
}
