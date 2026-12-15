using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media.Animation;
using Passw0rd.App.Models;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>
/// The unlocked-vault shell. The menu is the open vault's (its provider's contents and features);
/// the footer is Passw0rd's own tools. The title bar (search, vault menu, Lock) is in
/// ShellPage.TitleBar.cs.
/// </summary>
public sealed partial class ShellPage : Page
{
    private const string NewFolderTag = "new-folder";
    private const string TypesTag = "group:types";
    private const string FoldersTag = "group:folders";
    private string? _selectedTag = "all";
    private string? _folderSignature;
    private bool _rebuilding;

    /// <summary>Expanded groups and organizations (by tag), kept while Passw0rd runs: the shell is rebuilt on every unlock.</summary>
    private static readonly HashSet<string> s_expanded = [];

    /// <summary>The last health check: kept while this vault stays open (the shell is rebuilt on lock).</summary>
    private readonly HealthState _health = new();

    public ShellPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        // The keyboard's Back key. Not in XAML: WinUI's parser has no name for it ("Failed to create
        // a 'Windows.System.VirtualKey' from the text 'GoBack'"), and that failed every unlock.
        var back = new KeyboardAccelerator { Key = Windows.System.VirtualKey.GoBack };
        back.Invoked += OnBackInvoked;
        KeyboardAccelerators.Add(back);
        // The mouse's back button, wherever the pointer is (inner controls may have handled the press).
        AddHandler(PointerPressedEvent, new PointerEventHandler(OnPointerPressed), handledEventsToo: true);
        Nav.Expanding += (_, a) =>
        {
            if (a.ExpandingItemContainer?.Tag is string t)
                s_expanded.Add(t);
        };
        Nav.Collapsed += (_, a) =>
        {
            if (a.CollapsedItemContainer?.Tag is string t)
                s_expanded.Remove(t);
        };
        ContentFrame.Navigated += OnContentNavigated;
        Unloaded += (_, _) =>
        {
            DetachTitleBar();
            App.Vaults.ContentChanged -= OnContentChanged;
            App.Vaults.StatusUpdated -= OnStatusUpdated;
            App.Vaults.PropertyChanged -= OnVaultsPropertyChanged;
            BrowserRequests.Arrived -= OnBrowserRequest;
        };

        // The menu's width: at least room for its entries' names, at most half the window.
        MenuSplitter.Attach("menu", defaultLength: 268, minimum: 220,
            () => ActualWidth > 0 ? Math.Min(480, ActualWidth / 2) : 480,
            this, width =>
            {
                Nav.OpenPaneLength = width;
                // Straddles the edge, mostly on the page side so the menu's scroll bar stays reachable.
                MenuSplitter.Margin = new Thickness(width - 1, 0, 0, 0);
            });
        Nav.DisplayModeChanged += (_, _) => UpdateMenuSplitter();
        Nav.PaneOpened += (_, _) => UpdateMenuSplitter();
        Nav.PaneClosed += (_, _) => UpdateMenuSplitter();
        Loaded += (_, _) => UpdateMenuSplitter();
    }

    /// <summary>The menu can be resized only while it is open beside the page (not compact, not over it).</summary>
    private void UpdateMenuSplitter() =>
        MenuSplitter.Visibility = Nav.DisplayMode == NavigationViewDisplayMode.Expanded && Nav.IsPaneOpen
            ? Visibility.Visible
            : Visibility.Collapsed;

    private static VaultInfo Vault => App.Vaults.Current!;

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        AttachTitleBar();
        App.Vaults.ContentChanged += OnContentChanged;
        App.Vaults.StatusUpdated += OnStatusUpdated;
        App.Vaults.PropertyChanged += OnVaultsPropertyChanged;
        BrowserRequests.Arrived += OnBrowserRequest;
        RollbackWarning.IsOpen = Vault.RollbackDetected;
        await RebuildMenuAsync();
        // The browser extension asked for this vault while it was locked or another was open.
        await ShowBrowserRequestAsync();
    }

    private async void OnBrowserRequest(object? sender, EventArgs e) => await ShowBrowserRequestAsync();

    /// <summary>
    /// The browser extension's "View in Passw0rd" (the login, selected in All items) or "New login"
    /// (the editor, with the site's address and name filled in). An editor with changes asks first.
    /// </summary>
    private async Task ShowBrowserRequestAsync()
    {
        if (!IsLoaded || App.Vaults.Current is not { Unlocked: true } || BrowserRequests.Take(Vault.Id) is not { } request)
            return;
        if (!await ConfirmLeaveAsync())
            return;
        _selectedTag = "all";
        _reverting = true;
        try
        {
            Nav.SelectedItem = AllNavItems().FirstOrDefault(i => (string)i.Tag == "all");
        }
        finally
        {
            _reverting = false;
        }
        var all = new ItemFilter { All = true };
        ShowPage(typeof(ItemsPage), request.Reason == "view"
            ? new ItemsQuery("All items", all, request.ItemId)
            : new ItemsQuery("All items", all) { NewLogin = new NewLoginRequest(request.Url, request.Name) });
    }

    private async void OnContentChanged(object? sender, string vaultId)
    {
        if (vaultId != Vault.Id)
            return;
        _health.MarkChanged();
        await RebuildMenuAsync();
    }

    private static NavigationViewItem Item(string text, string glyph, string tag) => new()
    {
        Content = text,
        Tag = tag,
        Icon = new FontIcon { Glyph = glyph },
    };

    /// <summary>A heading item that only opens and closes its children; it remembers which it was.</summary>
    private static NavigationViewItem Group(string text, string glyph, string tag, IEnumerable<NavigationViewItem> children)
    {
        var group = Item(text, glyph, tag);
        group.SelectsOnInvoked = false;
        foreach (var child in children)
            group.MenuItems.Add(child);
        group.IsExpanded = s_expanded.Contains(tag);
        return group;
    }

    /// <summary>Builds the filter / folder menu from the current vault content.</summary>
    private async Task RebuildMenuAsync()
    {
        ItemList list;
        try
        {
            list = await App.Core.ListItemsAsync(Vault.Id, new ItemFilter { All = true }, "");
        }
        catch (CoreException)
        {
            return; // Locked meanwhile; the window is about to show the unlock page.
        }

        // Only folders, organizations, collections and the item types a policy removed change the
        // menu; leave it (and the open page) alone otherwise.
        var signature = string.Join('\n',
            list.Folders.Select(f => "f" + f.Id + "=" + f.Name)
                .Concat(list.Organizations.Select(o => "o" + o.Id + "=" + o.Name))
                .Concat(list.Collections.Select(c => "c" + c.Id + "=" + c.Name))
                .Append("t" + RestrictedTypesKey(Vault)));
        if (signature == _folderSignature)
            return;
        _folderSignature = signature;

        _rebuilding = true;
        try
        {
            BuildMenu(list);
        }
        finally
        {
            _rebuilding = false;
        }
    }

    /// <summary>
    /// The open vault's menu: its contents, what its provider adds (Send for a Bitwarden account),
    /// its health check and its own settings page. Types and folders are groups, closed unless opened.
    /// </summary>
    private void BuildMenu(ItemList list)
    {
        var account = Vault.Kind == VaultKind.Bitwarden;
        var items = Nav.MenuItems;
        items.Clear();
        items.Add(Item("All items", "\uE8A9", "all"));
        items.Add(Item("Favorites", "\uE734", "favorites"));

        // Types an organization policy removed are not offered as filters.
        var restricted = Vault.Policy?.RestrictedTypes ?? [];
        _menuRestrictedTypes = RestrictedTypesKey(Vault);
        items.Add(Group("Types", "\uE8FD", TypesTag,
            ItemTypes.All.Where(t => !restricted.Contains((int)t))
                .Select(t => Item(ItemTypes.PluralName(t), ItemTypes.Glyph(t), "type:" + (int)t))));

        var folders = list.Folders.Select(f =>
        {
            var item = Item(f.Name, "\uE8B7", "folder:" + f.Id);
            item.ContextFlyout = FolderMenu(f);
            return item;
        }).ToList();
        folders.Add(Item("No folder", "\uE8F4", "nofolder"));
        folders.Add(new NavigationViewItem
        {
            Content = "New folder",
            Tag = NewFolderTag,
            SelectsOnInvoked = false,
            Icon = new FontIcon { Glyph = "\uE710" },
        });
        items.Add(Group("Folders", "\uE8B7", FoldersTag, folders));

        if (list.Organizations.Count > 0)
        {
            items.Add(Item("My vault", "\uE77B", "personal"));
            foreach (var org in list.Organizations)
            {
                var orgItem = Item(org.Name, "\uE902", "org:" + org.Id);
                foreach (var c in list.Collections.Where(c => c.OrganizationId == org.Id))
                    orgItem.MenuItems.Add(Item(c.Name, "\uE8F1", "collection:" + c.Id));
                orgItem.IsExpanded = s_expanded.Contains("org:" + org.Id);
                items.Add(orgItem);
            }
        }

        if (account)
            items.Add(Item("Send", "\uE724", "send"));
        items.Add(Item("Archive", "\uE7B8", "archive"));
        items.Add(Item(Vault.Kind == VaultKind.Kdbx ? "Recycle bin" : "Trash", "\uE74D", "trash"));
        // A check of this vault's items; its results belong to the vault.
        items.Add(Item("Health", "\uE95E", "health"));
        items.Add(account ? Item("Account", "\uE779", "vault") : Item("Vault settings", "\uE90F", "vault"));

        var restore = AllNavItems().FirstOrDefault(i => (string)i.Tag == _selectedTag) ?? (NavigationViewItem)Nav.MenuItems[0];
        Nav.SelectedItem = restore;
    }

    private MenuFlyout FolderMenu(Folder folder)
    {
        var rename = new MenuFlyoutItem { Text = "Rename…", Icon = new FontIcon { Glyph = "\uE8AC" } };
        rename.Click += async (_, _) =>
        {
            var name = await Dialogs.PromptAsync("Rename folder", "Name", folder.Name);
            if (name is null)
                return;
            await Run(() => App.Core.SaveFolderAsync(Vault.Id, new Folder { Id = folder.Id, Name = name }));
        };
        var delete = new MenuFlyoutItem { Text = "Delete folder", Icon = new FontIcon { Glyph = "\uE74D" } };
        delete.Click += async (_, _) =>
        {
            // KeePass databases delete a group as KeePass does: with its subfolders and items.
            var text = Vault.Kind != VaultKind.Kdbx
                ? $"\"{folder.Name}\" will be deleted. Its items are kept and moved to \"No folder\"."
                : Vault.RecycleBinDisabled
                    ? $"\"{folder.Name}\", its subfolders and all their items will be deleted forever: this database's recycle bin is turned off. This cannot be undone."
                    : $"\"{folder.Name}\", its subfolders and their items move to the recycle bin.";
            if (await Dialogs.ConfirmAsync("Delete folder?", text, "Delete", destructive: true))
            {
                if (_selectedTag == "folder:" + folder.Id)
                    _selectedTag = "all";
                await Run(() => App.Core.DeleteFolderAsync(Vault.Id, folder.Id));
            }
        };
        var menu = new MenuFlyout();
        menu.Items.Add(rename);
        menu.Items.Add(delete);
        return menu;
    }

    private async Task Run(Func<Task> action)
    {
        try
        {
            await action();
            App.Vaults.NotifyContentChanged(Vault.Id);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Something went wrong", ex);
        }
    }

    private async void OnItemInvoked(NavigationView sender, NavigationViewItemInvokedEventArgs args)
    {
        var tag = args.InvokedItemContainer?.Tag as string;
        if (tag == NewFolderTag)
        {
            var name = await Dialogs.PromptAsync("New folder", "Name (use / to nest, e.g. Work/Servers)", "", "Create");
            if (!string.IsNullOrWhiteSpace(name))
                await Run(() => App.Core.SaveFolderAsync(Vault.Id, new Folder { Name = name }));
        }
        else if (tag is not null && tag == _selectedTag && ContentFrame.CanGoBack)
        {
            // The highlighted entry again (Health while one of its items is open): back to it.
            await GoBackAsync(toStart: true);
        }
    }

    /// <summary>Set while the menu selection is put back after "keep editing".</summary>
    private bool _reverting;

    /// <summary>Leaving the open page: an item or Send editor with changes asks first.</summary>
    private async Task<bool> ConfirmLeaveAsync() => ContentFrame.Content switch
    {
        ItemsPage items => await items.ViewModel.ConfirmDiscardAsync(),
        SendsPage sends => await sends.ViewModel.ConfirmDiscardAsync(),
        _ => true,
    };

    private bool _clearingBackStack;

    /// <summary>
    /// Opens a page from the menu. Menu pages are not a history: Back only returns from a page one of
    /// them opened (an item from Health, or About from Settings).
    /// </summary>
    private void ShowPage(Type page, object? parameter)
    {
        _clearingBackStack = true;
        try
        {
            ContentFrame.Navigate(page, parameter, new SuppressNavigationTransitionInfo());
            ContentFrame.BackStack.Clear();
        }
        finally
        {
            _clearingBackStack = false;
        }
        UpdateBackButton();
    }

    private async Task GoBackAsync(bool toStart = false)
    {
        if (!ContentFrame.CanGoBack || !await ConfirmLeaveAsync() || !ContentFrame.CanGoBack)
            return;
        if (toStart)
        {
            while (ContentFrame.BackStack.Count > 1)
                ContentFrame.BackStack.RemoveAt(ContentFrame.BackStack.Count - 1);
        }
        ContentFrame.GoBack(new SuppressNavigationTransitionInfo());
    }

    /// <summary>Alt+Left and the keyboard's Back key.</summary>
    private async void OnBackInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (!ContentFrame.CanGoBack)
            return;
        args.Handled = true;
        await GoBackAsync();
    }

    private async void OnPointerPressed(object sender, PointerRoutedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsXButton1Pressed || !ContentFrame.CanGoBack)
            return;
        e.Handled = true;
        await GoBackAsync();
    }


    private IEnumerable<NavigationViewItem> AllNavItems() =>
        Nav.MenuItems.Concat(Nav.FooterMenuItems).OfType<NavigationViewItem>()
            .SelectMany(i => i.MenuItems.OfType<NavigationViewItem>().Prepend(i));

    private async void OnSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_reverting || args.SelectedItem is not NavigationViewItem { Tag: string tag } item)
            return;
        // Re-selecting the current entry while the menu is rebuilt must not reload the page.
        if (_rebuilding && tag == _selectedTag && ContentFrame.Content is not null)
            return;
        // Only a choice the user made asks; a rebuild that drops the open folder just moves on.
        if (!_rebuilding && tag != _selectedTag && !await ConfirmLeaveAsync())
        {
            _reverting = true;
            try
            {
                Nav.SelectedItem = AllNavItems().FirstOrDefault(i => (string)i.Tag == _selectedTag);
            }
            finally
            {
                _reverting = false;
            }
            return;
        }
        _selectedTag = tag;
        var title = item.Content as string ?? "";
        switch (tag)
        {
            case "generator":
                ShowPage(typeof(GeneratorPage), null);
                break;
            case "send":
                ShowPage(typeof(SendsPage), null);
                break;
            case "health":
                ShowPage(typeof(HealthPage), _health);
                break;
            case "settings":
                ShowPage(typeof(SettingsPage), null);
                break;
            case "vault":
                ShowPage(typeof(VaultSettingsPage), null);
                break;
            default:
                // The search carries over from list to list (narrow it down by type, folder, ...).
                ShowPage(typeof(ItemsPage), new ItemsQuery(title, FilterFor(tag)) { Query = SearchBox.Text });
                break;
        }
    }

    private static ItemFilter FilterFor(string tag) => tag switch
    {
        "favorites" => new ItemFilter { Favorites = true },
        "trash" => new ItemFilter { Trash = true },
        "nofolder" => new ItemFilter { NoFolder = true },
        "archive" => new ItemFilter { Archive = true },
        "personal" => new ItemFilter { Personal = true },
        _ when tag.StartsWith("org:", StringComparison.Ordinal) => new ItemFilter { OrganizationId = tag[4..] },
        _ when tag.StartsWith("collection:", StringComparison.Ordinal) => new ItemFilter { CollectionId = tag[11..] },
        _ when tag.StartsWith("type:", StringComparison.Ordinal) => new ItemFilter { Type = (ItemType)int.Parse(tag[5..], System.Globalization.CultureInfo.InvariantCulture) },
        _ when tag.StartsWith("folder:", StringComparison.Ordinal) => new ItemFilter { FolderId = tag[7..] },
        _ => new ItemFilter { All = true },
    };

    private static string RestrictedTypesKey(VaultInfo vault) => string.Join(',', vault.Policy?.RestrictedTypes ?? []);

    /// <summary>The item types the menu was built without.</summary>
    private string _menuRestrictedTypes = "";

    private async void OnStatusUpdated(object? sender, VaultInfo info)
    {
        if (info.Id != App.Vaults.Current?.Id)
            return;
        UpdateVaultButton();
        // A sync brings the policy after its content change rebuilt the menu: a policy that
        // removes item types changes the Types group only now.
        if (RestrictedTypesKey(info) != _menuRestrictedTypes)
            await RebuildMenuAsync();
    }

    /// <summary>The vault's info was replaced (a sync from Account, a rename, ...): the title bar
    /// shows its name and whether it is offline.</summary>
    private void OnVaultsPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(VaultService.Current))
            UpdateVaultButton();
    }

    private async void OnLock(object sender, RoutedEventArgs e) => await App.Vaults.LockAllAsync();

    /// <summary>Ctrl+L. Locking never waits for unsaved edits: it is the safe direction.</summary>
    private async void OnLockInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        await App.Vaults.LockAllAsync();
    }
}
