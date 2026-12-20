using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;
using Passw0rd.App.Models;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.ViewModels;

public enum RowKind
{
    Field,
    Totp,
    Uri,
    Attachment,
    Info,
}

/// <summary>One line of the item view: a label, a (possibly masked) value and its actions.</summary>
public sealed partial class DetailRow : ObservableObject
{
    public const string Mask = "••••••••";
    private readonly ItemDetailViewModel _owner;

    internal DetailRow(ItemDetailViewModel owner, RowKind kind, string label, string display)
    {
        _owner = owner;
        Kind = kind;
        Label = label;
        Display = display;
    }

    public RowKind Kind { get; }
    public string Label { get; }
    public FieldRef? Ref { get; init; }
    public bool IsSecret { get; init; }
    public bool IsMultiline { get; init; }
    public string? AttachmentId { get; init; }
    public string? FileName { get; init; }
    public string? Url { get; init; }

    [ObservableProperty]
    public partial string Display { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RevealGlyph), nameof(RevealLabel), nameof(RevealAutomationName))]
    public partial bool IsRevealed { get; set; }

    [ObservableProperty]
    public partial double TotpProgress { get; set; }

    [ObservableProperty]
    public partial string TotpSeconds { get; set; } = "";

    public bool CanCopy => Ref is not null;
    public bool IsTotp => Kind == RowKind.Totp;
    public bool IsAttachment => Kind == RowKind.Attachment;
    public bool UseMonospace => IsSecret || IsTotp;
    public bool CanReveal => IsSecret;
    public bool CanOpen => Url is not null;
    public string RevealGlyph => IsRevealed ? "\uED1A" : "\uE7B3";
    public string RevealLabel => IsRevealed ? "Hide" : "Show";
    public string RevealAutomationName => $"{RevealLabel} {Label}";
    public string CopyAutomationName => $"Copy {Label}";

    [RelayCommand]
    private Task CopyAsync() => _owner.CopyAsync(this);

    [RelayCommand]
    private Task RevealAsync() => _owner.ToggleRevealAsync(this);

    [RelayCommand]
    private Task OpenAsync() => _owner.OpenUriAsync(this);

    [RelayCommand]
    private Task SaveAttachmentAsync() => _owner.SaveAttachmentAsync(this);

    public bool CanDeleteAttachment => IsAttachment && _owner.CanAttach;

    [RelayCommand]
    private Task DeleteAttachmentAsync() => _owner.DeleteAttachmentAsync(this);
}

/// <summary>Read-only view of one item. Secrets are fetched only when revealed or copied.</summary>
public sealed partial class ItemDetailViewModel : ObservableObject, IDisposable
{
    /// <summary>How long a shown secret stays visible before it is hidden again.</summary>
    public static readonly TimeSpan RevealFor = TimeSpan.FromSeconds(30);

    private readonly string _vaultId;
    private readonly DispatcherQueueTimer _timer;
    private readonly DispatcherQueueTimer _hideTimer;
    private bool _repromptSatisfied;

    public ItemDetailViewModel(string vaultId, ItemDetail detail, VaultContext context)
    {
        ArgumentNullException.ThrowIfNull(detail);
        ArgumentNullException.ThrowIfNull(context);
        _vaultId = vaultId;
        Item = detail.Item;
        Present = [.. detail.SecretFieldsPresent];
        PresentTypeFields = [.. detail.SecretTypeFields];
        Permissions = detail.Permissions ?? new ItemPermissions { Edit = true, ViewPassword = true, Delete = true, Restore = true, Organize = true };
        Type = ItemTypes.Of(Item);
        FolderName = context.Folders.FirstOrDefault(f => f.Id == Item.FolderId)?.Name ?? "";
        OrganizationName = context.Organizations.FirstOrDefault(o => o.Id == Item.OrganizationId)?.Name ?? "";
        CollectionNames = string.Join(", ", context.Collections.Where(c => Item.CollectionIds.Contains(c.Id)).Select(c => c.Name));
        BuildRows();

        _timer = DispatcherQueue.GetForCurrentThread().CreateTimer();
        _timer.Interval = TimeSpan.FromSeconds(1);
        _timer.Tick += async (_, _) => await TickTotpAsync();
        if (TotpRow is not null)
        {
            _timer.Start();
            _ = TickTotpAsync();
        }

        // Shown secrets hide again after a while and when Passw0rd loses focus, so other programs
        // (UI Automation) and people nearby see them for less time, and Passw0rd drops the text.
        _hideTimer = DispatcherQueue.GetForCurrentThread().CreateTimer();
        _hideTimer.Interval = RevealFor;
        _hideTimer.IsRepeating = false;
        _hideTimer.Tick += (_, _) => HideRevealed();
        if (App.Window is { } window)
            window.Activated += OnWindowActivated;
    }

    private void OnWindowActivated(object sender, Microsoft.UI.Xaml.WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == Microsoft.UI.Xaml.WindowActivationState.Deactivated)
            HideRevealed();
    }

    private void HideRevealed()
    {
        _hideTimer.Stop();
        foreach (var r in Rows.Where(r => r.IsRevealed))
        {
            r.Display = DetailRow.Mask;
            r.IsRevealed = false;
        }
    }

    public Item Item { get; }
    public HashSet<FieldKind> Present { get; }
    public HashSet<uint> PresentTypeFields { get; }
    public ItemPermissions Permissions { get; }
    public bool CanEdit => Permissions.Edit && !IsDeleted;
    public bool CanDelete => Permissions.Delete;
    public bool CanRestore => Permissions.Restore && IsDeleted;
    public bool CanClone => Permissions.ViewPassword && !IsDeleted;
    public bool IsArchived => Item.ArchivedDate != 0;
    public bool CanArchive => Permissions.Edit && !IsDeleted;
    /// <summary>Past its expiry date (KeePass's expiry).</summary>
    public bool Expired => Item.ExpiryDate != 0 && Item.ExpiryDate <= DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    public bool ExpiresLater => Item.ExpiryDate != 0 && !Expired;
    public string ExpiryLine => Item.ExpiryDate == 0 ? "" : (Expired ? "Expired " : "Expires ") + Format(Item.ExpiryDate);
    public string ArchiveLabel => IsArchived ? "Unarchive" : "Archive";
    public bool CanEditCollections => HasOrganization && Permissions.Edit && !IsDeleted;
    public bool CanAttach => Permissions.Edit && Permissions.ViewPassword && !IsDeleted;
    public bool PasswordsHidden => !Permissions.ViewPassword;
    /// <summary>Organization the item belongs to (Bitwarden), or empty for the user's own vault.</summary>
    public string OrganizationName { get; }
    public bool HasOrganization => OrganizationName.Length > 0;
    public bool IsPersonal => Item.OrganizationId.Length == 0;
    public string CollectionNames { get; }
    public string OwnerLine => HasOrganization
        ? OrganizationName + (CollectionNames.Length > 0 ? " · " + CollectionNames : "")
        : "";
    public ItemType Type { get; }
    public string Name => Item.Name;
    public string TypeName => ItemTypes.Name(Type);
    public string Glyph => ItemTypes.Glyph(Type);
    public string FolderName { get; }
    public bool HasFolder => FolderName.Length > 0;
    public bool IsDeleted => Item.DeletedDate != 0;
    public bool NeedsReprompt => Item.Reprompt == Reprompt.Password;
    public string Notes => Item.Notes;
    public bool HasNotes => Item.Notes.Length > 0;
    public ObservableCollection<DetailRow> Rows { get; } = [];
    public DetailRow? TotpRow { get; private set; }

    [ObservableProperty]
    public partial bool Favorite { get; set; }

    public string Metadata
    {
        get
        {
            var parts = new List<string>
            {
                "Updated " + Format(Item.RevisionDate),
                "Created " + Format(Item.CreationDate),
            };
            if (Item.Login is { PasswordRevisionDate: > 0 } l)
                parts.Insert(1, "Password updated " + Format(l.PasswordRevisionDate));
            if (IsDeleted)
                parts.Insert(0, "Deleted " + Format(Item.DeletedDate));
            return string.Join("  ·  ", parts);
        }
    }

    private static string Format(long ms) =>
        ms <= 0 ? "-" : DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime().ToString("g", CultureInfo.CurrentCulture);

    /// <summary>"site · user · created date", as the view and the editor show a passkey.</summary>
    internal static string DescribePasskey(Fido2Credential pk) =>
        $"{pk.RpId}{(pk.UserName.Length > 0 ? " · " + pk.UserName : "")} · created {Format(pk.CreationDate)}";

    private void BuildRows()
    {
        Favorite = Item.Favorite;
        foreach (var spec in ItemFields.For(Type))
        {
            var value = ItemFields.Get(Item, spec.Key);
            if (spec.IsSecret)
            {
                if (spec.Kind == FieldKind.TotpSecret)
                {
                    if (Present.Contains(FieldKind.TotpSecret))
                    {
                        TotpRow = new DetailRow(this, RowKind.Totp, "Verification code (TOTP)", "------")
                        {
                            Ref = new FieldRef { Kind = FieldKind.Totp },
                        };
                        Rows.Add(TotpRow);
                    }
                    continue;
                }
                if (spec.Kind == FieldKind.TypeField ? PresentTypeFields.Contains(spec.Index) : Present.Contains(spec.Kind))
                {
                    Rows.Add(new DetailRow(this, RowKind.Field, spec.Label, DetailRow.Mask)
                    {
                        Ref = spec.Ref,
                        IsSecret = true,
                        IsMultiline = spec.Editor == FieldEditor.SecretMultiline,
                    });
                }
            }
            else if (value.Length > 0)
            {
                Rows.Add(new DetailRow(this, RowKind.Field, spec.Label, value)
                {
                    Ref = spec.Ref,
                    IsMultiline = spec.Editor == FieldEditor.Multiline,
                });
            }
        }

        if (PasswordsHidden && Item.Login is not null)
            Rows.Add(new DetailRow(this, RowKind.Info, "Password", "Hidden by your organization"));

        if (Item.Card is { } card && (card.ExpMonth.Length > 0 || card.ExpYear.Length > 0))
        {
            // Month and year are shown together (the individual specs are only for editing).
            for (var i = Rows.Count - 1; i >= 0; i--)
            {
                if (Rows[i].Label.StartsWith("Expiration", StringComparison.Ordinal))
                    Rows.RemoveAt(i);
            }
            Rows.Add(new DetailRow(this, RowKind.Field, "Expiration", $"{card.ExpMonth}/{card.ExpYear}".Trim('/'))
            {
                Ref = new FieldRef { Kind = FieldKind.CardExpiration },
            });
        }

        if (Item.Login is { } login)
        {
            var defaultMatch = App.Settings.Current.DefaultUriMatch;
            for (var i = 0; i < login.Uris.Count; i++)
            {
                var uri = login.Uris[i].Uri;
                var match = login.Uris[i].Match;
                var label = i == 0 ? "Website" : $"Website {i + 1}";
                if (UriMatches.NonDefaultLabel(match) is { } mode)
                    label += " · " + mode;
                var isRegex = UriMatches.Effective(match, defaultMatch) == UriMatch.Regex;
                Rows.Add(new DetailRow(this, RowKind.Uri, label, uri)
                {
                    Ref = new FieldRef { Kind = FieldKind.Uri, Index = (uint)i },
                    Url = !isRegex && Uri.TryCreate(uri, UriKind.Absolute, out var u) && (u.Scheme == "https" || u.Scheme == "http") ? uri : null,
                });
            }
            foreach (var pk in login.Fido2Credentials)
            {
                Rows.Add(new DetailRow(this, RowKind.Info, "Passkey", DescribePasskey(pk)));
            }
        }

        for (var i = 0; i < Item.Fields.Count; i++)
        {
            var f = Item.Fields[i];
            var label = string.IsNullOrWhiteSpace(f.Name) ? "Custom field" : f.Name;
            var r = new FieldRef { Kind = FieldKind.CustomField, Index = (uint)i };
            Rows.Add(f.Type switch
            {
                CustomFieldType.Hidden => new DetailRow(this, RowKind.Field, label, DetailRow.Mask) { Ref = r, IsSecret = true },
                CustomFieldType.Boolean => new DetailRow(this, RowKind.Field, label, f.Value == "true" ? "Yes" : "No"),
                CustomFieldType.Linked => new DetailRow(this, RowKind.Info, label, "Linked to " + (f.LinkedId == 100 ? "username" : "password")),
                _ => new DetailRow(this, RowKind.Field, label, f.Value) { Ref = f.Value.Length > 0 ? r : null },
            });
        }

        for (var i = 0; i < Item.PasswordHistory.Count; i++)
        {
            Rows.Add(new DetailRow(this, RowKind.Field, "Previous password · " + Format(Item.PasswordHistory[i].LastUsedDate), DetailRow.Mask)
            {
                Ref = new FieldRef { Kind = FieldKind.PasswordHistory, Index = (uint)i },
                IsSecret = true,
            });
        }

        foreach (var a in Item.Attachments)
        {
            Rows.Add(new DetailRow(this, RowKind.Attachment, "Attachment", $"{a.FileName}  ({FormatSize(a.Size)})")
            {
                AttachmentId = a.Id,
                FileName = a.FileName,
            });
        }
    }

    private static string FormatSize(ulong bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        _ => $"{bytes / (1024.0 * 1024):0.#} MB",
    };

    /// <summary>For items marked "ask for master password": verify once per view.</summary>
    public async Task<bool> EnsureRepromptAsync()
    {
        if (!NeedsReprompt || _repromptSatisfied)
            return true;
        _repromptSatisfied = await SecureDialogs.VerifyAsync(
            "Master password required",
            $"\"{Name}\" is protected. Enter the master password to continue.",
            "Master password",
            (buffer, fromSecureDesktop) => App.Core.VerifyPasswordAsync(_vaultId, buffer, requireSecureDesktop: fromSecureDesktop),
            vault: App.Vaults.Vaults.FirstOrDefault(v => v.Id == _vaultId));
        return _repromptSatisfied;
    }

    internal async Task CopyAsync(DetailRow row)
    {
        if (row.Ref is null || ((row.IsSecret || row.Kind == RowKind.Totp) && !await EnsureRepromptAsync()))
            return;
        try
        {
            await App.Core.CopyFieldAsync(_vaultId, Item.Id, row.Ref, App.Window.Hwnd, (uint)App.Settings.Current.ClipboardClearSeconds);
            Copied?.Invoke(this, row.Label);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't copy", ex);
        }
    }

    /// <summary>Copies the first field of one of <paramref name="kinds"/> (keyboard shortcuts); false if the item has none.</summary>
    public async Task<bool> CopyFirstAsync(IReadOnlyCollection<FieldKind> kinds)
    {
        ArgumentNullException.ThrowIfNull(kinds);
        if (Rows.FirstOrDefault(r => r.Ref is { } f && kinds.Contains(f.Kind)) is not { } row)
            return false;
        await CopyAsync(row);
        return true;
    }

    internal async Task ToggleRevealAsync(DetailRow row)
    {
        if (row.Ref is null)
            return;
        if (row.IsRevealed)
        {
            row.Display = DetailRow.Mask;
            row.IsRevealed = false;
            return;
        }
        if (!await EnsureRepromptAsync())
            return;
        try
        {
            row.Display = await App.Core.RevealFieldAsync(_vaultId, Item.Id, row.Ref);
            row.IsRevealed = true;
            // Each reveal starts the time again.
            _hideTimer.Stop();
            _hideTimer.Start();
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't show the value", ex);
        }
    }

    internal async Task OpenUriAsync(DetailRow row)
    {
        if (row.Url is not null && Uri.TryCreate(row.Url, UriKind.Absolute, out var uri))
            await Links.OpenAsync(uri);
    }

    internal async Task SaveAttachmentAsync(DetailRow row)
    {
        if (row.AttachmentId is null || !await EnsureRepromptAsync())
            return;
        var path = await FilePickers.SaveFileAsync(row.FileName ?? "attachment");
        if (path is null)
            return;
        try
        {
            await App.Core.ExportAttachmentAsync(_vaultId, Item.Id, row.AttachmentId, path);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't save the attachment", ex);
        }
    }

    private bool _fetching;

    private async Task TickTotpAsync()
    {
        if (TotpRow is null || _fetching)
            return;
        if (NeedsReprompt && !_repromptSatisfied)
        {
            TotpRow.Display = "••• •••";
            TotpRow.TotpSeconds = "";
            return;
        }
        _fetching = true;
        try
        {
            var code = await App.Core.GetTotpAsync(_vaultId, Item.Id);
            TotpRow.Display = code.Code.Length == 6 ? code.Code[..3] + " " + code.Code[3..] : code.Code;
            TotpRow.TotpSeconds = code.RemainingSeconds.ToString(CultureInfo.CurrentCulture);
            TotpRow.TotpProgress = 100.0 * code.RemainingSeconds / Math.Max(1, code.Period);
        }
        catch (CoreException)
        {
            TotpRow.Display = "Invalid key";
            _timer.Stop();
        }
        finally
        {
            _fetching = false;
        }
    }

    /// <summary>Raised after a successful copy (label of the copied field).</summary>
    public event EventHandler<string>? Copied;

    /// <summary>Raised after an attachment was deleted (its file name).</summary>
    public event EventHandler<string>? AttachmentDeleted;

    internal async Task DeleteAttachmentAsync(DetailRow row)
    {
        if (row.AttachmentId is null || !CanAttach)
            return;
        var name = row.FileName ?? "attachment";
        if (!await Dialogs.ConfirmAsync("Delete attachment?", $"\"{name}\" will be removed from this item.", "Delete", destructive: true))
            return;
        try
        {
            await App.Core.DeleteAttachmentAsync(_vaultId, Item.Id, row.AttachmentId);
            AttachmentDeleted?.Invoke(this, name);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't delete the attachment", ex);
        }
    }

    public void Dispose()
    {
        _timer.Stop();
        if (App.Window is { } window)
            window.Activated -= OnWindowActivated;
        // Drop revealed values.
        HideRevealed();
    }
}
