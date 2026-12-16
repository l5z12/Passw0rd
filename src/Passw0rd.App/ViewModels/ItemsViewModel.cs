using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passw0rd.App.Models;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.ViewModels;

/// <summary>A list entry. Non-secret summary data only.</summary>
public sealed record ItemRow(ItemSummary Summary)
{
    private static readonly ItemPermissions s_all = new() { Edit = true, ViewPassword = true, Delete = true, Restore = true, Organize = true };

    public string Id => Summary.Id;
    public string Name => Summary.Name;
    public string Subtitle => Summary.Subtitle;
    public bool HasSubtitle => Summary.Subtitle.Length > 0;
    public string Glyph => ItemTypes.Glyph(Summary.Type);
    public bool Favorite => Summary.Favorite;
    public bool HasTotp => Summary.HasTotp;
    public bool HasPasskey => Summary.HasPasskey;
    public bool HasAttachments => Summary.AttachmentCount > 0;
    /// <summary>Past its expiry date: struck through, as KeePass shows it.</summary>
    public bool Expired => Summary.ExpiryDate != 0 && Summary.ExpiryDate <= DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    public Windows.UI.Text.TextDecorations NameDecorations =>
        Expired ? Windows.UI.Text.TextDecorations.Strikethrough : Windows.UI.Text.TextDecorations.None;
    /// <summary>What the account may do with the item (everything, outside Bitwarden organizations).</summary>
    public ItemPermissions Permissions => Summary.Permissions ?? s_all;
    public bool CanCopyUsername => Summary.Type == ItemType.Login && Summary.Subtitle.Length > 0;
    public bool CanCopyPassword => Summary.HasPassword && Permissions.ViewPassword;
    /// <summary>The first website, if it can be opened in a browser.</summary>
    public Uri? Website => Uri.TryCreate(Summary.FirstUri, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) ? u : null;
    /// <summary>The website icon (shared per site; empty unless website icons are on).</summary>
    public Services.IconSlot Icon => Services.IconCache.Slot(Summary.Type == ItemType.Login ? Services.IconCache.DomainOf(Summary.FirstUri) : "");
}

public sealed partial class ItemsViewModel : ObservableObject, IDisposable
{
    private readonly ItemFilter _filter;
    private CancellationTokenSource? _searchDelay;
    private VaultContext _context = VaultContext.Empty;
    /// <summary>An action of the open item to run once this item's view has loaded (from the list's menu).</summary>
    private (string Id, Func<Task> Action)? _whenLoaded;
    private Func<Task>? _undo;
    private int _statusVersion;
    private bool _creatingFolder;

    public ItemsViewModel(ItemsQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);
        Title = query.Title;
        _filter = query.Filter;
        // The first load (from the page) already uses it; no delayed reload for it.
        _initialQuery = true;
        Query = query.Query;
        _initialQuery = false;
        App.Vaults.ContentChanged += OnContentChanged;
    }

    private bool _initialQuery;

    private static string VaultId => App.Vaults.Current!.Id;

    public string Title { get; }
    public bool IsTrash => _filter.KindCase == ItemFilter.KindOneofCase.Trash;
    public bool IsArchive => _filter.KindCase == ItemFilter.KindOneofCase.Archive;
    public bool CanCreate => !IsTrash && !IsArchive;
    public bool IsBitwarden => App.Vaults.Current?.Kind == VaultKind.Bitwarden;

    [ObservableProperty]
    public partial bool HasOrganizations { get; set; }
    public ObservableCollection<ItemRow> Items { get; } = [];

    [ObservableProperty]
    public partial string Query { get; set; } = "";

    [ObservableProperty]
    public partial ItemRow? Selected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetail), nameof(ShowEmptyPane))]
    public partial ItemDetailViewModel? Detail { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetail), nameof(ShowEditor), nameof(ShowEmptyPane))]
    public partial ItemEditViewModel? Editor { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowEmptyCreate), nameof(ShowClearSearch))]
    public partial bool IsEmpty { get; set; }

    [ObservableProperty]
    public partial string? Status { get; set; }

    /// <summary>The toast's follow-up button (Undo), or null.</summary>
    [ObservableProperty]
    public partial string? StatusAction { get; set; }

    /// <summary>The toast points something out (expired items) rather than confirming an action.</summary>
    [ObservableProperty]
    public partial bool StatusIsWarning { get; set; }

    public bool ShowDetail => Detail is not null && Editor is null;
    public bool ShowEditor => Editor is not null;
    public bool ShowEmptyPane => Detail is null && Editor is null;

    public string CountText => Items.Count.ToString(CultureInfo.CurrentCulture);
    /// <summary>KeePass calls its trash the recycle bin.</summary>
    public static string BinName => App.Vaults.Current?.Kind == VaultKind.Kdbx ? "recycle bin" : "trash";
    public static string EmptyBinText => "Empty " + BinName;
    public string EmptyText => IsTrash ? $"The {BinName} is empty." : IsArchive ? "Nothing is archived." : Query.Length > 0 ? "No items match your search." : "No items here yet.";
    public string EmptyGlyph => Query.Length > 0 ? "\uE721" : IsTrash ? "\uE74D" : IsArchive ? "\uE7B8" : "\uE8F1";
    /// <summary>An empty list (not a search) where items can be made: offer the first one.</summary>
    public bool ShowEmptyCreate => IsEmpty && CanCreate && Query.Length == 0 && !IsRestricted(ItemType.Login);

    /// <summary>Item types an organization policy removed (Bitwarden accounts).</summary>
    private static bool IsRestricted(ItemType type) => App.Vaults.Current?.Policy?.RestrictedTypes.Contains((int)type) == true;
    public bool ShowClearSearch => IsEmpty && Query.Length > 0;
    /// <summary>Whether Ctrl+Z has something to undo (the toast's button may offer something else).</summary>
    public bool CanUndo => _undo is not null && StatusAction == "Undo";

    public async Task LoadAsync(string? selectId = null)
    {
        ItemList list;
        try
        {
            list = await App.Core.ListItemsAsync(VaultId, _filter, Query);
        }
        catch (CoreException)
        {
            return;
        }
        _context = VaultContext.From(list);
        HasOrganizations = _context.HasOrganizations;
        var keep = selectId ?? Selected?.Id;
        Items.Clear();
        foreach (var s in list.Items)
            Items.Add(new ItemRow(s));
        _ = Services.IconCache.LoadAsync(VaultId, Items.Where(r => r.Summary.Type == ItemType.Login).Select(r => Services.IconCache.DomainOf(r.Summary.FirstUri)));
        IsEmpty = Items.Count == 0;
        OnPropertyChanged(nameof(EmptyText));
        OnPropertyChanged(nameof(EmptyGlyph));
        OnPropertyChanged(nameof(CountText));
        OnPropertyChanged(nameof(ShowEmptyCreate));
        OnPropertyChanged(nameof(ShowClearSearch));
        if (App.Vaults.TakeExpiryNotice(VaultId))
            _ = PointOutExpiredAsync();
        if (Editor is { } editor)
        {
            editor.UpdateFolders(_context.Folders);
            // A sync or a search while editing: keep the list on the item being edited.
            Selected = Items.FirstOrDefault(i => i.Id == editor.ItemId && editor.ItemId.Length > 0);
            return;
        }
        var match = Items.FirstOrDefault(i => i.Id == keep);
        if (match is null)
        {
            Selected = null;
            CloseDetail();
        }
        else if (!ReferenceEquals(match, Selected))
        {
            Selected = match;
        }
    }

    partial void OnQueryChanged(string value)
    {
        if (_initialQuery)
            return;
        _searchDelay?.Cancel();
        _searchDelay?.Dispose();
        _searchDelay = new CancellationTokenSource();
        var token = _searchDelay.Token;
        _ = Task.Delay(150, token).ContinueWith(
            _ => App.Window.DispatcherQueue.TryEnqueue(async () => await LoadAsync()),
            token,
            TaskContinuationOptions.OnlyOnRanToCompletion,
            TaskScheduler.Default);
    }

    async partial void OnSelectedChanged(ItemRow? value)
    {
        if (Editor is { } editor)
        {
            // A reload clears the selection for a moment; only picking another item leaves the editor.
            if (value is null || (editor.ItemId.Length > 0 && value.Id == editor.ItemId))
                return;
            await LeaveEditorForAsync(editor);
            return;
        }
        await ShowDetailAsync(value);
    }

    /// <summary>Another item was picked while editing: discard (asking first if anything changed) or stay.</summary>
    private async Task LeaveEditorForAsync(ItemEditViewModel editor)
    {
        if (await ConfirmDiscardAsync())
        {
            if (ReferenceEquals(Editor, editor))
                Editor = null;
            await ShowDetailAsync(Selected);
        }
        else if (ReferenceEquals(Editor, editor))
        {
            Selected = Items.FirstOrDefault(i => i.Id == editor.ItemId && editor.ItemId.Length > 0);
        }
    }

    /// <summary>True when the editor can close: nothing changed, or the user chose to discard.</summary>
    public async Task<bool> ConfirmDiscardAsync()
    {
        if (Editor is not { IsDirty: true } editor)
            return true;
        return await Dialogs.ConfirmAsync(
            "Discard changes?",
            editor.IsNew ? "The new item hasn't been saved." : $"Your changes to \"{editor.OriginalName}\" haven't been saved.",
            "Discard",
            destructive: true);
    }

    private async Task ShowDetailAsync(ItemRow? value)
    {
        CloseDetail();
        if (value is null)
            return;
        var then = _whenLoaded is { } pending && pending.Id == value.Id ? pending.Action : null;
        _whenLoaded = null;
        try
        {
            var detail = await App.Core.GetItemAsync(VaultId, value.Id, includeSecrets: false);
            if (Selected?.Id == value.Id && Editor is null)
            {
                CloseDetail();
                Detail = new ItemDetailViewModel(VaultId, detail, _context);
                Detail.Copied += (_, label) => ShowStatus($"{label} copied" + ClearHint());
                Detail.AttachmentDeleted += async (_, name) =>
                {
                    App.Vaults.NotifyContentChanged(VaultId);
                    await ShowDetailAsync(Selected);
                    ShowStatus($"\"{name}\" deleted");
                };
                if (then is not null)
                    await then();
            }
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't open the item", ex);
        }
    }

    private static string ClearHint() =>
        App.Settings.Current.ClipboardClearSeconds > 0 ? $"; clears in {App.Settings.Current.ClipboardClearSeconds} s" : "";

    private void CloseDetail()
    {
        Detail?.Dispose();
        Detail = null;
    }

    private async void OnContentChanged(object? sender, string vaultId)
    {
        if (vaultId == App.Vaults.Current?.Id)
            await LoadAsync();
    }

    /// <summary>Shows a toast; with <paramref name="undo"/>, it offers Undo for a while (also Ctrl+Z).</summary>
    public void ShowStatus(string text, Func<Task>? undo = null, string action = "Undo", bool warning = false)
    {
        var version = ++_statusVersion;
        StatusIsWarning = warning;
        _undo = undo;
        StatusAction = undo is null ? null : action;
        Status = text;
        _ = HideStatusAsync(version, undo is null ? 3000 : 8000);
    }

    private async Task HideStatusAsync(int version, int milliseconds)
    {
        await Task.Delay(milliseconds);
        if (version != _statusVersion)
            return;
        Status = null;
        StatusAction = null;
        _undo = null;
    }

    [RelayCommand]
    private async Task UndoAsync()
    {
        var undo = _undo;
        if (undo is null)
            return;
        _undo = null;
        _statusVersion++;
        Status = null;
        StatusAction = null;
        await undo();
    }

    [RelayCommand]
    private async Task New(string type)
    {
        var t = Enum.Parse<ItemType>(type);
        if (!CanCreate || IsRestricted(t) || !await ConfirmDiscardAsync())
            return;
        var item = ItemTypes.New(t);
        if (t == ItemType.SshKey)
        {
            // As in Bitwarden: a new SSH key item starts with a fresh Ed25519 key (paste over it to import one).
            try
            {
                var key = await App.Core.GenerateSshKeyAsync($"{Environment.UserName}@{Environment.MachineName}");
                item.SshKey.PrivateKey = key.PrivateKey;
                item.SshKey.PublicKey = key.PublicKey;
                item.SshKey.Fingerprint = key.Fingerprint;
            }
            catch (CoreException)
            {
                // An empty key item is still useful for pasting one in.
            }
        }
        if (_filter.KindCase == ItemFilter.KindOneofCase.FolderId)
            item.FolderId = _filter.FolderId;
        if (_filter.KindCase == ItemFilter.KindOneofCase.OrganizationId)
            item.OrganizationId = _filter.OrganizationId;
        if (_filter.KindCase == ItemFilter.KindOneofCase.CollectionId
            && _context.Collections.FirstOrDefault(c => c.Id == _filter.CollectionId) is { } collection)
        {
            item.OrganizationId = collection.OrganizationId;
            item.CollectionIds.Add(collection.Id);
        }
        item.Favorite = _filter.KindCase == ItemFilter.KindOneofCase.Favorites;
        StartEditor(item, isNew: true);
    }

    /// <summary>A new login for a website, named after it (the browser extension's New login).</summary>
    public async Task NewLoginAsync(string url, string name)
    {
        if (!CanCreate || IsRestricted(ItemType.Login) || !await ConfirmDiscardAsync())
            return;
        var item = ItemTypes.New(ItemType.Login);
        item.Name = name;
        item.Login.Uris.Add(new LoginUri { Uri = url });
        StartEditor(item, isNew: true);
    }

    /// <summary>Opens the editor in the item pane. New items leave the list without a selection.</summary>
    private void StartEditor(Item item, bool isNew)
    {
        CloseDetail();
        Editor = MakeEditor(item, isNew);
        if (isNew)
            Selected = null;
    }

    private ItemEditViewModel MakeEditor(Item item, bool isNew)
    {
        var editor = new ItemEditViewModel(item, _context, isNew);
        // Let the ComboBox finish closing its dropdown before reverting its selection and opening the dialog.
        editor.CreateFolderHandler = () => App.Window.DispatcherQueue.TryEnqueue(() => _ = CreateFolderAsync(editor));
        foreach (var f in editor.Fields.Where(f => f.CanGenerate))
            f.GenerateHandler = GeneratePasswordAsync;
        return editor;
    }

    private async Task CreateFolderAsync(ItemEditViewModel editor)
    {
        if (!ReferenceEquals(Editor, editor))
            return;
        editor.RestoreSelectedFolder();
        if (_creatingFolder || Dialogs.IsOpen)
            return;
        _creatingFolder = true;
        try
        {
            var name = await Dialogs.PromptAsync("New folder", "Name (use / to nest, e.g. Work/Servers)", "", "Create");
            if (string.IsNullOrWhiteSpace(name) || !ReferenceEquals(Editor, editor))
                return;
            var saved = await App.Core.SaveFolderAsync(VaultId, new Folder { Name = name });
            if (ReferenceEquals(Editor, editor))
                editor.SelectNewFolder(saved);
            App.Vaults.NotifyContentChanged(VaultId);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't create the folder", ex);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Another dialog opened meanwhile (WinUI shows one at a time).
        }
        finally
        {
            _creatingFolder = false;
        }
    }

    private static async Task GeneratePasswordAsync(EditField field)
    {
        if (field.Value.Length > 0 && !await Dialogs.ConfirmAsync("Replace password?", "The current password will be replaced (it is kept in the password history when you save).", "Replace"))
            return;
        var g = App.Settings.Current.Generator;
        // An organization policy may require one kind; the core raises the options to its minimums.
        var required = App.Vaults.Current?.Policy?.Generator?.OverrideType;
        var passphrase = required is { Length: > 0 } ? required == "passphrase" : g.Kind == "passphrase";
        var request = passphrase
            ? new GenerateRequest { Passphrase = new PassphraseOptions { Words = (uint)g.Words, Separator = g.Separator, Capitalize = g.Capitalize, IncludeNumber = g.IncludeNumber } }
            : new GenerateRequest
            {
                Password = new PasswordOptions
                {
                    Length = (uint)g.Length, Uppercase = g.Uppercase, Lowercase = g.Lowercase, Numbers = g.Numbers, Special = g.Special,
                    MinNumbers = (uint)g.MinNumbers, MinSpecial = (uint)g.MinSpecial, AvoidAmbiguous = g.AvoidAmbiguous,
                },
            };
        request.VaultId = App.Vaults.Current?.Id ?? "";
        try
        {
            field.Value = (await App.Core.GenerateAsync(request)).Value;
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't generate a password", ex);
        }
    }

    [RelayCommand]
    private async Task EditAsync()
    {
        if (Detail is null || !Detail.CanEdit || !await Detail.EnsureRepromptAsync())
            return;
        try
        {
            var full = await App.Core.GetItemAsync(VaultId, Detail.Item.Id, includeSecrets: true);
            StartEditor(full.Item, isNew: false);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't edit the item", ex);
        }
    }

    [RelayCommand]
    private async Task CloneAsync()
    {
        if (Detail is null || !await Detail.EnsureRepromptAsync())
            return;
        var full = (await App.Core.GetItemAsync(VaultId, Detail.Item.Id, includeSecrets: true)).Item;
        full.Id = "";
        full.Name += " - Copy";
        full.PasswordHistory.Clear();
        full.Attachments.Clear();
        full.Login?.Fido2Credentials.Clear();
        StartEditor(full, isNew: true);
    }

    [RelayCommand]
    private async Task CopyJsonAsync()
    {
        if (Detail is null || !await Detail.EnsureRepromptAsync())
            return;
        try
        {
            await App.Core.CopyItemJsonAsync(VaultId, Detail.Item.Id, App.Window.Hwnd, (uint)App.Settings.Current.ClipboardClearSeconds);
            ShowStatus("Copied as Bitwarden JSON" + ClearHint());
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't copy the item", ex);
        }
    }

    [RelayCommand]
    private async Task ExportItemAsync()
    {
        if (Detail is null || !await Detail.EnsureRepromptAsync())
            return;
        await InterchangeDialogs.ExportAsync([Detail.Item.Id], Detail.Item.Name);
    }

    [RelayCommand]
    private async Task TransferAsync(string? mode)
    {
        if (Detail is null || !await Detail.EnsureRepromptAsync())
            return;
        var move = mode == "move";
        var id = Detail.Item.Id;
        await InterchangeDialogs.TransferAsync(id, Detail.Item.Name, move);
        if (move)
            await LoadAsync(null);
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (Editor is null)
            return;
        var item = Editor.Build();
        if (item.Name.Length == 0)
        {
            Editor.Error = "Give the item a name.";
            return;
        }
        try
        {
            var saved = await App.Core.SaveItemAsync(VaultId, item, keepBlankSecrets: false);
            Editor = null;
            await LoadAsync(saved.Id);
            if (Selected?.Id == saved.Id)
                await ShowDetailAsync(Selected);
            App.Vaults.NotifyContentChanged(VaultId);
            ShowStatus("Saved");
        }
        catch (CoreException ex)
        {
            if (Editor is not null)
                Editor.Error = Dialogs.Describe(ex);
        }
    }

    [RelayCommand]
    private async Task CancelAsync()
    {
        if (Editor is null || !await ConfirmDiscardAsync())
            return;
        Editor = null;
        await ShowDetailAsync(Selected);
    }

    [RelayCommand]
    private async Task AttachAsync()
    {
        if (Detail is null || !await Detail.EnsureRepromptAsync())
            return;
        var path = await FilePickers.OpenAnyFileAsync();
        if (path is null)
            return;
        try
        {
            await App.Core.AddAttachmentAsync(VaultId, Detail.Item.Id, path);
            await ShowDetailAsync(Selected);
            ShowStatus("Attachment added");
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't attach the file", ex);
        }
    }

    /// <summary>Runs a vault operation; failures (offline, permissions) are shown, not thrown.</summary>
    private static async Task<bool> TryAsync(string title, Func<Task> action)
    {
        try
        {
            await action();
            return true;
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync(title, ex);
            return false;
        }
    }

    [RelayCommand]
    private async Task ToggleFavoriteAsync()
    {
        if (Detail is null)
            return;
        var detail = Detail;
        var fav = !detail.Favorite;
        if (await TryAsync("Couldn't change the favorite", () => App.Core.SetFavoriteAsync(VaultId, detail.Item.Id, fav)))
            detail.Favorite = fav;
        await LoadAsync();
    }

    [RelayCommand]
    private async Task DeleteAsync()
    {
        if (Detail is { CanDelete: true } detail)
            await DeleteItemAsync(detail.Item.Id, detail.Name);
    }

    /// <summary>
    /// To the trash (with Undo), or for good after asking: from the trash, and in KeePass databases
    /// whose recycle bin is turned off (as KeePass does).
    /// </summary>
    private async Task DeleteItemAsync(string id, string name)
    {
        var noBin = !IsTrash && App.Vaults.Current is { Id: var current, RecycleBinDisabled: true } && current == VaultId;
        if (IsTrash || noBin)
        {
            var text = noBin
                ? $"This database's recycle bin is turned off, so \"{name}\" will be deleted forever."
                : $"\"{name}\" will be deleted forever.";
            // KeePass databases: other entries may show this one's fields through references,
            // which would come out empty. KeePassXC offers to put the values in their place.
            var references = await ReferencesToAsync(id);
            var replace = false;
            if (references.Count > 0)
            {
                var names = string.Join(", ", references.Take(3).Select(n => $"\"{n}\""));
                if (references.Count > 3)
                    names += $" and {references.Count - 3} more";
                var who = references.Count == 1 ? $"{names} refers" : $"{names} refer";
                var answer = await Dialogs.ChooseAsync(
                    "Delete permanently?",
                    $"{text} {who} to its fields. Put the values in place of those references, or delete anyway and leave them empty?",
                    "Replace and delete",
                    "Delete anyway");
                if (answer == Microsoft.UI.Xaml.Controls.ContentDialogResult.None)
                    return;
                replace = answer == Microsoft.UI.Xaml.Controls.ContentDialogResult.Primary;
            }
            else if (!await Dialogs.ConfirmAsync("Delete permanently?", text + " This cannot be undone.", "Delete", destructive: true))
            {
                return;
            }
            await TryAsync("Couldn't delete the item", () => App.Core.DeleteItemAsync(VaultId, id, permanent: true, replaceReferences: replace));
        }
        else if (await TryAsync("Couldn't delete the item", () => App.Core.DeleteItemAsync(VaultId, id, permanent: false)))
        {
            ShowStatus(
                App.Vaults.Current?.Kind == VaultKind.Kdbx ? "Moved to the recycle bin" : "Moved to the trash; items are deleted after 30 days",
                async () =>
                {
                    if (await TryAsync("Couldn't restore the item", () => App.Core.RestoreItemAsync(VaultId, id)))
                    {
                        await LoadAsync(id);
                        ShowStatus("Restored");
                    }
                });
        }
        await LoadAsync();
    }

    /// <summary>
    /// After the vault's first unlock: how many items have expired or expire soon, with Show
    /// to search for them (KeePassXC searches <c>is:expired-3</c> after unlocking).
    /// </summary>
    private async Task PointOutExpiredAsync()
    {
        var days = App.Settings.Current.ExpiryNoticeDays;
        if (days < 0)
            return;
        var query = days == 0 ? "is:expired" : string.Create(CultureInfo.InvariantCulture, $"is:expired-{days}");
        int count;
        try
        {
            count = (await App.Core.ListItemsAsync(VaultId, null, query)).Items.Count;
        }
        catch (CoreException)
        {
            return;
        }
        if (count == 0)
            return;
        var items = count == 1 ? "1 item has" : $"{count} items have";
        var text = days == 0 ? $"{items} expired" : $"{items} expired or expire within {days} days";
        ShowStatus(text, () =>
        {
            Query = query;
            return Task.CompletedTask;
        }, "Show", warning: true);
    }

    /// <summary>Items referring to <paramref name="id"/> by its UUID; none if the core can't say.</summary>
    private async Task<IReadOnlyList<string>> ReferencesToAsync(string id)
    {
        try
        {
            return await App.Core.ListReferencesAsync(VaultId, id);
        }
        catch (CoreException)
        {
            return Array.Empty<string>();
        }
    }

    [RelayCommand]
    private async Task RestoreAsync()
    {
        if (Detail is { CanRestore: true } detail)
            await RestoreItemAsync(detail.Item.Id);
    }

    private async Task RestoreItemAsync(string id)
    {
        if (await TryAsync("Couldn't restore the item", () => App.Core.RestoreItemAsync(VaultId, id)))
            ShowStatus("Restored");
        await LoadAsync();
    }

    [RelayCommand]
    private async Task EmptyTrashAsync()
    {
        if (await Dialogs.ConfirmAsync($"Empty the {BinName}?", $"Every item in the {BinName} will be deleted forever.", EmptyBinText, destructive: true))
        {
            await TryAsync($"Couldn't empty the {BinName}", () => App.Core.EmptyTrashAsync(VaultId));
            await LoadAsync();
        }
    }

    [RelayCommand]
    private async Task ArchiveAsync()
    {
        if (Detail is { CanArchive: true } detail)
            await SetArchivedAsync(detail.Item.Id, archive: !detail.IsArchived);
    }

    private async Task SetArchivedAsync(string id, bool archive)
    {
        if (await TryAsync("Couldn't archive the item", () => App.Core.ArchiveItemAsync(VaultId, id, archive)))
        {
            ShowStatus(archive ? "Archived; find it under Archive" : "Moved back to the vault", async () =>
            {
                if (await TryAsync("Couldn't undo", () => App.Core.ArchiveItemAsync(VaultId, id, !archive)))
                    await LoadAsync(id);
            });
        }
        await LoadAsync();
    }

    /// <summary>Moves a personal item into an organization (Bitwarden).</summary>
    [RelayCommand]
    private async Task MoveToOrganizationAsync()
    {
        if (Detail is null || !Detail.IsPersonal || !await Detail.EnsureRepromptAsync())
            return;
        var id = Detail.Item.Id;
        var choice = await OrganizationDialogs.PickAsync(_context, "Move to organization",
            $"\"{Detail.Name}\" will belong to the organization. Its members with access to the chosen collections can see it; you cannot move it back.",
            "Move", organizationId: null, selected: []);
        if (choice is null)
            return;
        if (await TryAsync("Couldn't move the item", () => App.Core.ShareItemAsync(VaultId, id, choice.OrganizationId, choice.CollectionIds)))
        {
            ShowStatus("Moved to " + (_context.Organizations.FirstOrDefault(o => o.Id == choice.OrganizationId)?.Name ?? "the organization"));
            await LoadAsync(id);
            await ShowDetailAsync(Selected);
        }
    }

    [RelayCommand]
    private async Task EditCollectionsAsync()
    {
        if (Detail is null || Detail.IsPersonal)
            return;
        var item = Detail.Item;
        var choice = await OrganizationDialogs.PickAsync(_context, "Collections",
            "Choose the collections this item is in.", "Save", item.OrganizationId, [.. item.CollectionIds]);
        if (choice is null)
            return;
        if (await TryAsync("Couldn't change the collections", () => App.Core.SetItemCollectionsAsync(VaultId, item.Id, choice.CollectionIds)))
        {
            ShowStatus("Collections saved");
            await LoadAsync(item.Id);
            await ShowDetailAsync(Selected);
        }
    }

    // ---- actions on a list row (its context menu) and on the selected item (keyboard) ----

    /// <summary>Copies a login's username, password or verification code without opening it first.</summary>
    public async Task CopyRowAsync(ItemRow row, FieldKind kind)
    {
        ArgumentNullException.ThrowIfNull(row);
        var label = kind switch { FieldKind.Username => "Username", FieldKind.Password => "Password", _ => "Verification code" };
        // The open item knows its fields and whether the master password was asked for already.
        if (Detail is { } detail && detail.Item.Id == row.Id)
        {
            FieldKind[] kinds = kind == FieldKind.Username ? [FieldKind.Username, FieldKind.IdentityUsername] : [kind];
            if (!await detail.CopyFirstAsync(kinds))
                ShowStatus($"This item has no {label.ToLowerInvariant()}");
            return;
        }
        var available = kind switch
        {
            FieldKind.Username => row.CanCopyUsername,
            FieldKind.Password => row.CanCopyPassword,
            FieldKind.Totp => row.HasTotp,
            _ => false,
        };
        if (!available)
        {
            ShowStatus($"This item has no {label.ToLowerInvariant()}");
            return;
        }
        if (kind != FieldKind.Username && row.Summary.Reprompt == Reprompt.Password
            && !await SecureDialogs.VerifyAsync(
                "Master password required",
                $"\"{row.Name}\" is protected. Enter the master password to continue.",
                "Master password",
                (buffer, fromSecureDesktop) => App.Core.VerifyPasswordAsync(VaultId, buffer, requireSecureDesktop: fromSecureDesktop),
                vault: App.Vaults.Vaults.FirstOrDefault(v => v.Id == VaultId)))
        {
            return;
        }
        try
        {
            await App.Core.CopyFieldAsync(VaultId, row.Id, new FieldRef { Kind = kind }, App.Window.Hwnd, (uint)App.Settings.Current.ClipboardClearSeconds);
            ShowStatus($"{label} copied" + ClearHint());
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't copy", ex);
        }
    }

    /// <summary>Keyboard copy (Ctrl+U / Ctrl+P / Ctrl+T) on the selected item; not while editing.</summary>
    public Task CopySelectedAsync(FieldKind kind) =>
        Selected is { } row && Editor is null ? CopyRowAsync(row, kind) : Task.CompletedTask;

    public static async Task OpenRowWebsiteAsync(ItemRow row)
    {
        if (row?.Website is { } uri)
            await Links.OpenAsync(uri);
    }

    public Task EditRowAsync(ItemRow row) => RunOnRowAsync(row, EditAsync);

    /// <summary>
    /// Runs one of the open item's commands (its More actions menu) on <paramref name="row"/> from
    /// the list's menu: the row opens first, so the item pane shows what the command acts on.
    /// </summary>
    public Task RunOnRowAsync(ItemRow row, IAsyncRelayCommand command, object? parameter = null)
    {
        ArgumentNullException.ThrowIfNull(command);
        return RunOnRowAsync(row, () => command.ExecuteAsync(parameter));
    }

    private async Task RunOnRowAsync(ItemRow row, Func<Task> action)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (Editor is not null)
        {
            if (!await ConfirmDiscardAsync())
                return;
            Editor = null;
        }
        if (Detail?.Item.Id == row.Id && Selected?.Id == row.Id)
        {
            await action();
            return;
        }
        _whenLoaded = (row.Id, action);
        if (ReferenceEquals(Selected, row))
            await ShowDetailAsync(row);
        else
            Selected = row;
    }

    public async Task ToggleRowFavoriteAsync(ItemRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        var fav = !row.Favorite;
        if (await TryAsync("Couldn't change the favorite", () => App.Core.SetFavoriteAsync(VaultId, row.Id, fav)) && Detail is { } detail && detail.Item.Id == row.Id)
            detail.Favorite = fav;
        await LoadAsync();
    }

    public Task DeleteRowAsync(ItemRow row) =>
        row is { Permissions.Delete: true } ? DeleteItemAsync(row.Id, row.Name) : Task.CompletedTask;

    public Task RestoreRowAsync(ItemRow row) =>
        row is { Permissions.Restore: true } ? RestoreItemAsync(row.Id) : Task.CompletedTask;

    public Task SetRowArchivedAsync(ItemRow row, bool archive) =>
        row is { Permissions.Edit: true } ? SetArchivedAsync(row.Id, archive) : Task.CompletedTask;

    public void Dispose()
    {
        App.Vaults.ContentChanged -= OnContentChanged;
        _searchDelay?.Cancel();
        _searchDelay?.Dispose();
        CloseDetail();
        Editor = null;
    }
}
