using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passw0rd.App.Models;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.ViewModels;

public sealed partial class EditField : ObservableObject
{
    public EditField(FieldSpec spec, string value)
    {
        Spec = spec;
        Value = value;
    }

    public FieldSpec Spec { get; }
    public string Label => Spec.Label;
    public IReadOnlyList<string>? Choices => Spec.Choices;
    public bool CanGenerate => Spec.CanGenerate;

    [ObservableProperty]
    public partial string Value { get; set; }

    /// <summary>Set by the editor to request a generated value for this field.</summary>
    public Func<EditField, Task>? GenerateHandler { get; set; }

    [RelayCommand]
    private async Task GenerateAsync()
    {
        if (GenerateHandler is not null)
            await GenerateHandler(this);
    }
}

/// <summary>Base for editable list rows that can remove themselves from their owner list.</summary>
public abstract partial class RemovableRow : ObservableObject
{
    internal Action<RemovableRow>? OnRemove { get; set; }

    [RelayCommand]
    private void Remove() => OnRemove?.Invoke(this);
}

public sealed partial class UriRow : RemovableRow
{
    private UriMatch _match;

    [ObservableProperty]
    public partial string Uri { get; set; } = "";

    public UriMatch Match
    {
        get => _match;
        set
        {
            if (SetProperty(ref _match, value))
            {
                OnPropertyChanged(nameof(MatchIndex));
                OnPropertyChanged(nameof(Placeholder));
            }
        }
    }

    public int MatchIndex
    {
        get => UriMatches.IndexOf(_match);
        set
        {
            // WinUI can briefly push -1 while recycling an ItemsRepeater row; ignore it.
            if (value < 0 || value >= UriMatches.PerUriLabels.Count)
                return;
            Match = UriMatches.At(value);
        }
    }

    public IReadOnlyList<string> MatchModes => UriMatches.PerUriLabels;

    public string Placeholder => UriMatches.Effective(_match, App.Settings.Current.DefaultUriMatch) == UriMatch.Regex
        ? @"^https://example\.com/.*"
        : "https://example.com";
}

public sealed partial class CustomFieldRow : RemovableRow
{
    public static readonly string[] TypeNames = ["Text", "Hidden", "Checkbox"];

    [ObservableProperty]
    public partial string Name { get; set; } = "";

    [ObservableProperty]
    public partial string Value { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHidden), nameof(IsBoolean), nameof(IsText))]
    public partial int TypeIndex { get; set; }

    public bool IsText => TypeIndex == 0;
    public bool IsHidden => TypeIndex == 1;
    public bool IsBoolean => TypeIndex == 2;

    public bool BoolValue
    {
        get => Value == "true";
        set => Value = value ? "true" : "false";
    }

    public IReadOnlyList<string> Types => TypeNames;
}

/// <summary>A passkey of the login being edited. It can't be changed, only removed (on Save).</summary>
public sealed class PasskeyRow : RemovableRow
{
    public PasskeyRow(Fido2Credential credential)
    {
        Credential = credential;
        Description = ItemDetailViewModel.DescribePasskey(credential);
    }

    public Fido2Credential Credential { get; }
    public string Description { get; }
}

/// <summary>Who owns a new item: the user's own vault (empty id) or an organization.</summary>
public sealed record OwnerChoice(string Id, string Name);

/// <summary>An entry in the editor's folder dropdown: no folder, an existing folder, or the action to create one.</summary>
public sealed record FolderChoice(string Id, string Name, bool IsNewAction = false)
{
    public static readonly FolderChoice None = new("", "No folder");
    public static readonly FolderChoice NewFolder = new("", "New folder\u2026", IsNewAction: true);

    public override string ToString() => Name;
}

public sealed partial class CollectionChoice : ObservableObject
{
    public CollectionChoice(Collection collection, bool selected)
    {
        Collection = collection;
        IsSelected = selected;
    }

    public Collection Collection { get; }
    public string Name => Collection.Name;

    [ObservableProperty]
    public partial bool IsSelected { get; set; }
}

/// <summary>Editor for a new or existing item. Starts from the full item so data the form does not
/// show (passkeys, history, attachments, KeePass extensions) is carried through unchanged.</summary>
public sealed partial class ItemEditViewModel : ObservableObject
{
    private readonly Item _original;

    public ItemEditViewModel(Item original, VaultContext context, bool isNew)
    {
        ArgumentNullException.ThrowIfNull(original);
        ArgumentNullException.ThrowIfNull(context);
        _original = original;
        _context = context;
        IsNew = isNew;
        var folders = context.Folders;
        // An organization policy can require new items to belong to the organization.
        var personalAllowed = !(isNew && App.Vaults.Current?.Policy?.PersonalOwnership == true && context.Organizations.Count > 0);
        OwnerChoices = [.. personalAllowed ? [new OwnerChoice("", "My vault")] : Array.Empty<OwnerChoice>(), .. context.Organizations.Select(o => new OwnerChoice(o.Id, o.Name))];
        _selectedOwner = OwnerChoices.FirstOrDefault(o => o.Id == original.OrganizationId) ?? OwnerChoices[0];
        LoadCollections(_selectedOwner);
        OwnerName = context.Organizations.FirstOrDefault(o => o.Id == original.OrganizationId)?.Name ?? "";
        Type = ItemTypes.Of(original);
        Name = original.Name;
        Notes = original.Notes;
        Favorite = original.Favorite;
        AskMasterPassword = original.Reprompt == Reprompt.Password;
        Expires = original.ExpiryDate != 0;
        var expiry = original.ExpiryDate != 0
            ? DateTimeOffset.FromUnixTimeMilliseconds(original.ExpiryDate).ToLocalTime().DateTime
            : DateTime.Now.AddYears(1);
        _expiryDay = new DateTimeOffset(expiry.Date);
        ExpiryTime = new TimeSpan(expiry.Hour, expiry.Minute, 0);
        FolderChoices = [FolderChoice.None, .. folders.Select(f => new FolderChoice(f.Id, f.Name)), FolderChoice.NewFolder];
        _selectedFolder = FolderChoices.FirstOrDefault(f => !f.IsNewAction && f.Id == original.FolderId) ?? FolderChoices[0];
        foreach (var spec in ItemFields.For(Type))
            Fields.Add(new EditField(spec, ItemFields.Get(original, spec.Key)));
        if (original.Login is { } login)
        {
            foreach (var u in login.Uris)
                AddUriRow(new UriRow { Uri = u.Uri, Match = u.Match });
            if (Uris.Count == 0)
                AddUriRow(new UriRow());
            foreach (var pk in login.Fido2Credentials)
                Passkeys.Add(new PasskeyRow(pk) { OnRemove = r => Passkeys.Remove((PasskeyRow)r) });
        }
        Passkeys.CollectionChanged += (_, _) => OnPropertyChanged(nameof(HasPasskeys));
        foreach (var f in original.Fields.Where(f => f.Type != CustomFieldType.Linked))
            AddCustomFieldRow(new CustomFieldRow { Name = f.Name, Value = f.Value, TypeIndex = (int)f.Type });
        _linkedFields = [.. original.Fields.Where(f => f.Type == CustomFieldType.Linked)];
        // What Save would write if nothing is touched; anything else counts as a change.
        _baseline = Build();
    }

    private readonly Item _baseline;

    /// <summary>The item's id (empty for a new item).</summary>
    public string ItemId => _original.Id;

    /// <summary>The name the item had when editing started.</summary>
    public string OriginalName => _original.Name;

    /// <summary>Whether saving now would change the item (closing the editor then asks first).</summary>
    public bool IsDirty => !Build().Equals(_baseline);

    private void AddUriRow(UriRow row)
    {
        row.OnRemove = r => Uris.Remove((UriRow)r);
        Uris.Add(row);
    }

    private void AddCustomFieldRow(CustomFieldRow row)
    {
        row.OnRemove = r => CustomFields.Remove((CustomFieldRow)r);
        CustomFields.Add(row);
    }

    private readonly List<CustomField> _linkedFields;
    private readonly VaultContext _context;

    /// <summary>New items in a Bitwarden account with organizations: choose the owner.</summary>
    public bool ShowOwner => IsNew && _context.HasOrganizations;
    public List<OwnerChoice> OwnerChoices { get; }
    public ObservableCollection<CollectionChoice> CollectionChoices { get; } = [];
    public bool ShowCollections => ShowOwner && SelectedOwner.Id.Length > 0;
    /// <summary>Existing organization items show their owner (moving is a separate action).</summary>
    public string OwnerName { get; }
    public bool ShowOwnerName => !IsNew && OwnerName.Length > 0;

    // Owner and folder are never null. The page reuses its ComboBoxes for every editor: when
    // another editor opens, a box can drop its selection as its list is swapped, and x:Bind writes
    // that "nothing" into the NEW editor (Save would then put the item in no folder).
    private OwnerChoice _selectedOwner;
    private FolderChoice _selectedFolder;

    public OwnerChoice SelectedOwner
    {
        get => _selectedOwner;
        set
        {
            if (value is null || !SetProperty(ref _selectedOwner, value))
                return;
            OnPropertyChanged(nameof(ShowCollections));
            LoadCollections(value);
        }
    }

    private void LoadCollections(OwnerChoice owner)
    {
        CollectionChoices.Clear();
        if (owner.Id.Length == 0)
            return;
        var writable = _context.WritableCollections(owner.Id).ToList();
        foreach (var c in writable)
            CollectionChoices.Add(new CollectionChoice(c, _original.CollectionIds.Contains(c.Id) || writable.Count == 1));
    }

    public bool IsNew { get; }
    public ItemType Type { get; }
    public string Heading => (IsNew ? "New " : "Edit ") + ItemTypes.Name(Type).ToLowerInvariant();
    public bool IsLogin => Type == ItemType.Login;
    /// <summary>Folder choices: "No folder", the vault's folders, and "New folder…".</summary>
    public ObservableCollection<FolderChoice> FolderChoices { get; }
    public ObservableCollection<EditField> Fields { get; } = [];
    public ObservableCollection<UriRow> Uris { get; } = [];
    public ObservableCollection<CustomFieldRow> CustomFields { get; } = [];
    public int AttachmentCount => _original.Attachments.Count;
    public ObservableCollection<PasskeyRow> Passkeys { get; } = [];
    public bool HasPasskeys => Passkeys.Count > 0;

    [ObservableProperty]
    public partial string Name { get; set; }

    [ObservableProperty]
    public partial string Notes { get; set; }

    [ObservableProperty]
    public partial bool Favorite { get; set; }

    [ObservableProperty]
    public partial bool AskMasterPassword { get; set; }

    /// <summary>Bitwarden items don't expire; KeePass databases and Passw0rd vaults can.</summary>
    public static bool CanExpire => App.Vaults.Current?.Kind != VaultKind.Bitwarden;

    [ObservableProperty]
    public partial bool Expires { get; set; }

    private DateTimeOffset _expiryDay;

    /// <summary>The expiry's day (the date picker never clears it; a null from it is ignored).</summary>
    public DateTimeOffset? ExpiryDay
    {
        get => _expiryDay;
        set
        {
            if (value is { } v)
                SetProperty(ref _expiryDay, v);
        }
    }

    [ObservableProperty]
    public partial TimeSpan ExpiryTime { get; set; }

    /// <summary>
    /// KeePass's expiry presets: "now" (KeePassXC's "expire now"), "7d", "14d", or months ("1m",
    /// "3m", "6m", "12m").
    /// </summary>
    [RelayCommand]
    private void ExpireIn(string? preset)
    {
        DateTime at;
        if (preset == "now")
            at = DateTime.Now;
        else if (!string.IsNullOrEmpty(preset) && int.TryParse(preset[..^1], CultureInfo.InvariantCulture, out var n))
            at = preset[^1] == 'd' ? DateTime.Now.AddDays(n) : DateTime.Now.AddMonths(n);
        else
            return;
        Expires = true;
        ExpiryDay = new DateTimeOffset(at.Date);
        ExpiryTime = new TimeSpan(at.Hour, at.Minute, 0);
    }

    /// <summary>The expiry to save (ms), keeping the stored one's seconds if the minute is unchanged.</summary>
    private long BuildExpiry()
    {
        if (!Expires || !CanExpire)
            return 0;
        var local = DateTime.SpecifyKind(_expiryDay.Date + ExpiryTime, DateTimeKind.Local);
        var ms = new DateTimeOffset(local).ToUnixTimeMilliseconds();
        var stored = _original.ExpiryDate;
        return stored != 0 && stored / 60_000 == ms / 60_000 ? stored : ms;
    }

    /// <summary>Set by the items view model when the user picks "New folder…" in the dropdown.</summary>
    public Action? CreateFolderHandler { get; set; }

    public FolderChoice SelectedFolder
    {
        get => _selectedFolder;
        set
        {
            if (value is null)
                return;
            if (value.IsNewAction)
            {
                CreateFolderHandler?.Invoke();
                return;
            }
            SetProperty(ref _selectedFolder, value);
        }
    }

    /// <summary>Re-notifies the ComboBox after rejecting a non-folder choice such as "New folder…".</summary>
    public void RestoreSelectedFolder() => OnPropertyChanged(nameof(SelectedFolder));

    /// <summary>Adds a newly created folder in the core's alphabetical order and selects it.</summary>
    public void SelectNewFolder(Folder folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        var existing = FolderChoices.FirstOrDefault(f => !f.IsNewAction && f.Id == folder.Id);
        if (existing is not null)
        {
            SelectedFolder = existing;
            return;
        }
        var added = new FolderChoice(folder.Id, folder.Name);
        var key = folder.Name.ToLowerInvariant();
        // Index 0 is "No folder" and the last entry is "New folder…".
        var at = 1;
        while (at < FolderChoices.Count - 1 && string.CompareOrdinal(FolderChoices[at].Name.ToLowerInvariant(), key) <= 0)
            at++;
        FolderChoices.Insert(at, added);
        SelectedFolder = added;
    }

    /// <summary>Keeps the dropdown in sync if folders change (sync, sidebar) while the editor is open.</summary>
    public void UpdateFolders(IReadOnlyList<Folder> folders)
    {
        ArgumentNullException.ThrowIfNull(folders);
        List<FolderChoice> desired = [FolderChoice.None, .. folders.Select(f => new FolderChoice(f.Id, f.Name)), FolderChoice.NewFolder];
        if (FolderChoices.SequenceEqual(desired))
            return;
        var keepId = _selectedFolder.Id;
        FolderChoices.Clear();
        foreach (var choice in desired)
            FolderChoices.Add(choice);
        _selectedFolder = FolderChoices.FirstOrDefault(f => !f.IsNewAction && f.Id == keepId) ?? FolderChoices[0];
        OnPropertyChanged(nameof(SelectedFolder));
    }

    [ObservableProperty]
    public partial string? Error { get; set; }

    /// <summary>KeePass databases: a field can show another entry's field through a reference.</summary>
    public static bool CanReference => App.Vaults.Current?.Kind == VaultKind.Kdbx;

    /// <summary>
    /// Where a field reference can go, as KeePass 2's "Insert field reference" offers: the name,
    /// the type's text and secret fields, the first website and the notes (added at the end).
    /// </summary>
    public IReadOnlyList<(string Label, Action<string> Put)> ReferenceTargets()
    {
        var targets = new List<(string, Action<string>)> { ("Name", text => Name = text) };
        foreach (var f in Fields.Where(f => f.Spec.Editor is not FieldEditor.Choice && f.Spec.Key != "login.totp"))
            targets.Add((f.Label, text => f.Value = text));
        if (IsLogin)
        {
            targets.Add(("Website", text =>
            {
                if (Uris.Count == 0)
                    AddUriRow(new UriRow());
                Uris[0].Uri = text;
            }));
        }
        targets.Add(("Notes", text => Notes = Notes.Length == 0 ? text : Notes.TrimEnd() + Environment.NewLine + text));
        targets.Add(("A new custom field", text => AddCustomFieldRow(new CustomFieldRow { Name = "Reference", Value = text })));
        return targets;
    }

    [RelayCommand]
    private void AddUri() => AddUriRow(new UriRow());

    [RelayCommand]
    private void AddCustomField() => AddCustomFieldRow(new CustomFieldRow());

    /// <summary>The item to save: the original with every edited value applied.</summary>
    public Item Build()
    {
        var item = _original.Clone();
        item.Name = Name.Trim();
        item.Notes = Notes;
        item.Favorite = Favorite;
        item.Reprompt = AskMasterPassword ? Reprompt.Password : Reprompt.None;
        item.ExpiryDate = BuildExpiry();
        item.FolderId = SelectedFolder is { IsNewAction: false } folder ? folder.Id : "";
        foreach (var f in Fields)
            ItemFields.Set(item, f.Spec.Key, f.Value);
        if (item.Login is { } login)
        {
            login.Uris.Clear();
            foreach (var u in Uris.Where(u => !string.IsNullOrWhiteSpace(u.Uri)))
                login.Uris.Add(new LoginUri { Uri = NormalizeUri(u.Uri, u.Match), Match = u.Match });
            // Passkeys removed in the form are dropped; the others stay exactly as they were.
            login.Fido2Credentials.Clear();
            login.Fido2Credentials.AddRange(Passkeys.Select(p => p.Credential.Clone()));
        }
        item.Fields.Clear();
        foreach (var c in CustomFields.Where(c => c.Name.Length > 0 || c.Value.Length > 0))
            item.Fields.Add(new CustomField { Name = c.Name, Value = c.Value, Type = (CustomFieldType)c.TypeIndex });
        item.Fields.AddRange(_linkedFields);
        if (IsNew)
        {
            item.OrganizationId = SelectedOwner?.Id ?? "";
            item.CollectionIds.Clear();
            if (item.OrganizationId.Length > 0)
                item.CollectionIds.AddRange(CollectionChoices.Where(c => c.IsSelected).Select(c => c.Collection.Id));
        }
        return item;
    }

    /// <summary>
    /// Turns bare hostnames like "example.com" into "https://example.com", as Bitwarden does.
    /// Leaves regex patterns, KeePass placeholders (<c>{...}</c>), and explicit schemes verbatim,
    /// and uses <c>http://</c> for explicit port 80 so Host matching against <c>http://host/</c> works.
    /// </summary>
    private static string NormalizeUri(string uri, UriMatch match)
    {
        uri = uri.Trim();
        if (UriMatches.Effective(match, App.Settings.Current.DefaultUriMatch) == UriMatch.Regex)
            return uri;
        if (uri.Length == 0
            || uri.StartsWith('{')
            || uri.Contains("://", StringComparison.Ordinal)
            || !uri.Contains('.', StringComparison.Ordinal)
            || HasSchemeWithoutSlashes(uri))
        {
            return uri;
        }
        return (HasExplicitPort80(uri) ? "http://" : "https://") + uri;
    }

    /// <summary>True for RFC 3986 schemes without "//" (e.g. <c>mailto:a@b.com</c>, <c>urn:a.b:c</c>), false for <c>host:port</c>.</summary>
    private static bool HasSchemeWithoutSlashes(string uri)
    {
        var colon = uri.IndexOf(':');
        if (colon <= 0)
            return false;
        var authorityEnd = uri.IndexOfAny(['/', '?', '#']);
        if (authorityEnd >= 0 && authorityEnd < colon)
            return false;
        if (!char.IsAsciiLetter(uri[0]))
            return false;
        for (var i = 1; i < colon; i++)
        {
            var c = uri[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('+' or '-' or '.'))
                return false;
        }
        return !IsPortAfter(uri, colon);
    }

    private static bool HasExplicitPort80(string uri)
    {
        var colon = uri.IndexOf(':');
        if (colon <= 0)
            return false;
        var authorityEnd = uri.IndexOfAny(['/', '?', '#']);
        if (authorityEnd >= 0 && authorityEnd < colon)
            return false;
        var rest = uri.AsSpan(colon + 1);
        return rest.StartsWith("80", StringComparison.Ordinal)
            && (rest.Length == 2 || rest[2] is '/' or '?' or '#');
    }

    private static bool IsPortAfter(string uri, int colon)
    {
        var i = colon + 1;
        if (i >= uri.Length || !char.IsAsciiDigit(uri[i]))
            return false;
        while (i < uri.Length && char.IsAsciiDigit(uri[i]))
            i++;
        return i == uri.Length || uri[i] is '/' or '?' or '#';
    }
}
