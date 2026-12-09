using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Navigation;
using Passw0rd.App.Models;
using Passw0rd.App.ViewModels;
using Passw0rd.Core.Protocol;
using Windows.System;

namespace Passw0rd.App.Views;

public sealed partial class ItemsPage : Page
{
    private static readonly FontFamily s_mono = new("Cascadia Mono, Consolas");
    private static readonly FontFamily s_text = new("Segoe UI Variable Text, Segoe UI");

    /// <summary>The item pane keeps at least this much room when the list is dragged wider.</summary>
    internal const double MinDetailWidth = 360;

    public ItemsPage()
    {
        InitializeComponent();
        // Splitter (16) and the card's right margin (16) come off the room for the list.
        ListSplitter.Attach("items", defaultLength: 332, minimum: 240,
            () => Panes.ActualWidth > 0 ? Panes.ActualWidth - 32 - MinDetailWidth : double.MaxValue,
            Panes, width => ListColumn.Width = new GridLength(width));
        Loaded += (_, _) => UpdateBackButton();
    }

    public ItemsViewModel ViewModel { get; private set; } = null!;

    /// <summary>"Clear search" in an empty result: the shell puts the keyboard in its search box.</summary>
    public event EventHandler? SearchFocusRequested;

    public bool HasItems => ViewModel.Items.Count > 0;

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        var query = (ItemsQuery)e.Parameter;
        ViewModel = new ItemsViewModel(query);
        ViewModel.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(ItemsViewModel.Editor) && ViewModel.Editor is not null)
                DispatcherQueue.TryEnqueue(() => NameBox.Focus(FocusState.Programmatic));
        };
        Bindings.Update();
        await ViewModel.LoadAsync(query.SelectId);
        if (query.NewLogin is { } login)
            await ViewModel.NewLoginAsync(login.Url, login.Name);
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        ViewModel.Dispose();
    }

    // ---- back (opened from another page, e.g. a Health result) ----

    private void UpdateBackButton()
    {
        var previous = Frame?.BackStack.LastOrDefault();
        BackButton.Visibility = previous is null ? Visibility.Collapsed : Visibility.Visible;
        var label = previous?.SourcePageType == typeof(HealthPage) ? "Back to Health" : "Back";
        ToolTipService.SetToolTip(BackButton, label + " (Alt+Left)");
        AutomationProperties.SetName(BackButton, label);
    }

    private async void OnBack(object sender, RoutedEventArgs e)
    {
        if (Frame.CanGoBack && await ViewModel.ConfirmDiscardAsync() && Frame.CanGoBack)
            Frame.GoBack(new SuppressNavigationTransitionInfo());
    }

    private async void OnInsertReference(object sender, RoutedEventArgs e)
    {
        try
        {
            if (ViewModel.Editor is { } editor && App.Vaults.Current is { } vault)
                await FieldReferenceDialog.ShowAsync(editor, vault.Id);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or Passw0rd.Core.CoreException)
        {
            // Another dialog was open (WinUI shows one at a time), or the core failed.
            await Services.Dialogs.ErrorAsync("Couldn't insert the reference", ex);
        }
    }

    // ---- keyboard ----

    private void OnNewInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (ViewModel.CanCreate)
            ViewModel.NewCommand.Execute(nameof(ItemType.Login));
        args.Handled = true;
    }

    private async void OnCopyUsernameInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        await ViewModel.CopySelectedAsync(FieldKind.Username);
    }

    private async void OnCopyPasswordInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        await ViewModel.CopySelectedAsync(FieldKind.Password);
    }

    private async void OnCopyTotpInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        await ViewModel.CopySelectedAsync(FieldKind.Totp);
    }

    /// <summary>Ctrl+Z outside text boxes (they keep their own undo): the toast's Undo, while it shows.</summary>
    private void OnUndoInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (!ViewModel.CanUndo)
            return;
        ViewModel.UndoCommand.Execute(null);
        args.Handled = true;
    }

    /// <summary>Enter in the title bar's search: the first match, ready for Ctrl+U / Ctrl+P.</summary>
    public async Task SubmitSearchAsync()
    {
        // The list follows typing after a short pause; make sure it shows this query.
        await ViewModel.LoadAsync();
        FocusList();
    }

    /// <summary>The selected match (the first if none), with the keyboard: Down from the search box.</summary>
    public void FocusList()
    {
        if (ViewModel.Items.Count == 0)
            return;
        ViewModel.Selected ??= ViewModel.Items[0];
        if (List.ContainerFromItem(ViewModel.Selected) is ListViewItem container)
            container.Focus(FocusState.Keyboard);
        else
            List.Focus(FocusState.Keyboard);
    }

    private void OnClearSearch(object sender, RoutedEventArgs e)
    {
        ViewModel.Query = "";
        SearchFocusRequested?.Invoke(this, EventArgs.Empty);
    }

    private async void OnListKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Delete && ViewModel.Selected is { } row && ViewModel.Editor is null)
        {
            e.Handled = true;
            await ViewModel.DeleteRowAsync(row);
        }
    }

    // ---- the list's context menu ----

    private void OnListContextRequested(UIElement sender, ContextRequestedEventArgs args)
    {
        if (List.RowOf<ItemRow>(args.OriginalSource) is { } hit)
            RowMenu(hit.Row).ShowFor(hit.Container, args);
    }

    /// <summary>
    /// The entry's actions: quick ones that leave the selection as it is (copy, favorite, archive,
    /// delete), and everything the item's More actions menu offers, which opens the entry first.
    /// </summary>
    private MenuFlyout RowMenu(ItemRow row)
    {
        var vm = ViewModel;
        var menu = new MenuFlyout();
        var p = row.Permissions;

        if (vm.IsTrash)
        {
            if (p.Restore)
                menu.AddAction("Restore", "\uE777", () => vm.RestoreRowAsync(row));
            menu.AddSeparator();
            AddExportActions(menu, row);
            if (p.Delete)
            {
                menu.AddSeparator();
                menu.AddAction("Delete permanently", "\uE74D", () => vm.DeleteRowAsync(row), "Del");
            }
            return menu;
        }

        if (row.CanCopyUsername)
            menu.AddAction("Copy username", "\uE77B", () => vm.CopyRowAsync(row, FieldKind.Username), "Ctrl+U");
        if (row.CanCopyPassword)
            menu.AddAction("Copy password", "\uE8D7", () => vm.CopyRowAsync(row, FieldKind.Password), "Ctrl+P");
        if (row.HasTotp)
            menu.AddAction("Copy verification code", "\uE916", () => vm.CopyRowAsync(row, FieldKind.Totp), "Ctrl+T");
        if (row.Website is not null)
            menu.AddAction("Open website", "\uE8A7", () => ItemsViewModel.OpenRowWebsiteAsync(row));
        menu.AddSeparator();
        if (p.Edit)
            menu.AddAction("Edit", "\uE70F", () => vm.EditRowAsync(row), "Ctrl+E");
        menu.AddAction(row.Favorite ? "Remove from favorites" : "Add to favorites", row.Favorite ? "\uE8D9" : "\uE734", () => vm.ToggleRowFavoriteAsync(row));
        // The same conditions as the item's More actions menu (ItemDetailViewModel.Can*).
        if (p.ViewPassword)
            menu.AddAction("Clone", "\uE8C8", () => vm.RunOnRowAsync(row, vm.CloneCommand));
        if (p.Edit && p.ViewPassword)
            menu.AddAction("Add attachment\u2026", "\uE723", () => vm.RunOnRowAsync(row, vm.AttachCommand));
        if (p.Edit)
            menu.AddAction(row.Summary.Archived ? "Unarchive" : "Archive", "\uE7B8", () => vm.SetRowArchivedAsync(row, !row.Summary.Archived));
        var personal = row.Summary.OrganizationId.Length == 0;
        if (p.Edit && personal && vm.HasOrganizations)
            menu.AddAction("Move to organization\u2026", "\uE902", () => vm.RunOnRowAsync(row, vm.MoveToOrganizationCommand));
        if (p.Edit && !personal)
            menu.AddAction("Collections\u2026", "\uE8F1", () => vm.RunOnRowAsync(row, vm.EditCollectionsCommand));
        menu.AddSeparator();
        AddExportActions(menu, row);
        if (p.Delete)
        {
            menu.AddSeparator();
            menu.AddAction("Delete", "\uE74D", () => vm.DeleteRowAsync(row), "Del");
        }
        return menu;
    }

    /// <summary>Copy as JSON, export, and copy or move to another vault (also offered in the trash).</summary>
    private void AddExportActions(MenuFlyout menu, ItemRow row)
    {
        var vm = ViewModel;
        menu.AddAction("Copy as Bitwarden JSON", "\uE943", () => vm.RunOnRowAsync(row, vm.CopyJsonCommand));
        menu.AddAction("Export this item\u2026", "\uEDE1", () => vm.RunOnRowAsync(row, vm.ExportItemCommand));
        menu.AddAction("Copy to another vault\u2026", "\uE8C8", () => vm.RunOnRowAsync(row, vm.TransferCommand, "copy"));
        if (row.Permissions.Delete)
            menu.AddAction("Move to another vault\u2026", "\uE8DE", () => vm.RunOnRowAsync(row, vm.TransferCommand, "move"));
    }

    /// <summary>Hides item types an organization policy removed (Bitwarden accounts).</summary>
    private void OnNewMenuOpening(object? sender, object e)
    {
        if (sender is not MenuFlyout menu)
            return;
        var restricted = App.Vaults.Current?.Policy?.RestrictedTypes ?? [];
        foreach (var entry in menu.Items.OfType<MenuFlyoutItem>())
        {
            var hidden = entry.CommandParameter is string name
                && Enum.TryParse<Passw0rd.Core.Protocol.ItemType>(name, out var type)
                && restricted.Contains((int)type);
            entry.Visibility = hidden ? Visibility.Collapsed : Visibility.Visible;
        }
    }

    // x:Bind helpers.
    public static FontFamily FontFor(bool monospace) => monospace ? s_mono : s_text;

    public static double SizeFor(bool totp) => totp ? 22 : 14;

    public static string FolderSuffix(string? folder) => string.IsNullOrEmpty(folder) ? "" : "  ·  " + folder;

    public static Visibility Not(bool value) => value ? Visibility.Collapsed : Visibility.Visible;

    public static Visibility Is(bool value) => value ? Visibility.Visible : Visibility.Collapsed;


    /// <summary>"Move to organization": personal, editable items in accounts with organizations.</summary>
    public static Visibility CanMove(bool hasOrganizations, ViewModels.ItemDetailViewModel? detail) =>
        hasOrganizations && detail is { IsPersonal: true, CanEdit: true } ? Visibility.Visible : Visibility.Collapsed;
}

/// <summary>Picks the editor template for a field by its <see cref="FieldEditor"/>.</summary>
public sealed partial class EditFieldTemplateSelector : DataTemplateSelector
{
    public DataTemplate? Text { get; set; }
    public DataTemplate? Multiline { get; set; }
    public DataTemplate? Secret { get; set; }
    public DataTemplate? Choice { get; set; }

    protected override DataTemplate? SelectTemplateCore(object item) => (item as EditField)?.Spec.Editor switch
    {
        FieldEditor.Secret => Secret,
        FieldEditor.Multiline or FieldEditor.SecretMultiline => Multiline,
        FieldEditor.Choice => Choice,
        _ => Text,
    };

    protected override DataTemplate? SelectTemplateCore(object item, DependencyObject container) => SelectTemplateCore(item);
}
