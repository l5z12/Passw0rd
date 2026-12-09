using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.ViewModels;

internal static class SendFormat
{
    public const string TextGlyph = "\uE8A5";
    public const string FileGlyph = "\uE7C3";

    public static string Date(long ms) =>
        DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime().ToString("g", CultureInfo.CurrentCulture);

    public static string Size(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} bytes",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):0.#} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):0.##} GB",
    };

    public static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    public static bool Expired(SendSummary s) => s.ExpirationDate != 0 && s.ExpirationDate <= Now;

    public static bool LimitReached(SendSummary s) => s.MaxAccessCount > 0 && s.AccessCount >= s.MaxAccessCount;

    /// <summary>Why recipients can't open it, or null when they can.</summary>
    public static string? Unavailable(SendSummary s) =>
        s.Disabled ? "Disabled"
        : Expired(s) ? "Expired"
        : LimitReached(s) ? "Access limit reached"
        : s.DeletionDate <= Now ? "Being deleted"
        : null;
}

/// <summary>A list entry. Non-secret summary data only.</summary>
public sealed record SendRow(SendSummary Summary)
{
    public string Id => Summary.Id;
    public string Name => Summary.Name;
    public string Glyph => Summary.Type == SendType.File ? SendFormat.FileGlyph : SendFormat.TextGlyph;
    public string Subtitle => SendFormat.Unavailable(Summary) ?? "Deletes " + SendFormat.Date(Summary.DeletionDate);
    public bool HasPassword => Summary.HasPassword;
    public bool IsUnavailable => SendFormat.Unavailable(Summary) is not null;
}

/// <summary>The selected Send. Holds its text (SECRET-BEARING) while shown.</summary>
public sealed partial class SendDetailViewModel : ObservableObject
{
    public SendDetailViewModel(SendDetail detail)
    {
        ArgumentNullException.ThrowIfNull(detail);
        Detail = detail;
        Summary = detail.Summary;
        TextRevealed = !detail.HideText;
    }

    public SendDetail Detail { get; }
    public SendSummary Summary { get; }
    public string Name => Summary.Name;
    public string Glyph => IsFile ? SendFormat.FileGlyph : SendFormat.TextGlyph;
    public bool IsFile => Summary.Type == SendType.File;
    public bool IsText => !IsFile;
    public string TypeLine => IsFile ? "File Send" : "Text Send";
    public string FileLine => $"{Summary.FileName} ({SendFormat.Size(Summary.FileSize)})";
    public string? UnavailableReason => SendFormat.Unavailable(Summary);
    public bool IsUnavailable => UnavailableReason is not null;
    public string DeletionLine => SendFormat.Date(Summary.DeletionDate);
    public string ExpirationLine => Summary.ExpirationDate == 0 ? "Never" : SendFormat.Date(Summary.ExpirationDate);
    public string AccessLine => Summary.MaxAccessCount > 0
        ? $"{Summary.AccessCount} of {Summary.MaxAccessCount}"
        : Summary.AccessCount == 1 ? "1 (no limit)" : $"{Summary.AccessCount} (no limit)";
    public string PasswordLine => Summary.HasPassword ? "Recipients need a password" : "None";
    public string EmailLine => Summary.HideEmail ? "Hidden from recipients" : "Shown to recipients";
    public bool HasNotes => Detail.Notes.Length > 0;
    public string Notes => Detail.Notes;
    public bool HasPassword => Summary.HasPassword;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DisplayText), nameof(RevealGlyph), nameof(RevealLabel))]
    public partial bool TextRevealed { get; set; }

    public string DisplayText => TextRevealed ? Detail.Text : new string('•', Math.Min(Detail.Text.Length, 24));
    public string RevealGlyph => TextRevealed ? "\uED1A" : "\uE7B3";
    public string RevealLabel => TextRevealed ? "Hide text" : "Show text";

    [RelayCommand]
    private void ToggleReveal() => TextRevealed = !TextRevealed;
}

public sealed record DateChoice(string Label, long Ms)
{
    public override string ToString() => Label;
}

/// <summary>The Send editor. The password goes straight from its SecureInputBox to the core.</summary>
public sealed partial class SendEditViewModel : ObservableObject
{
    private static readonly (string Label, TimeSpan Span)[] s_spans =
    [
        ("1 hour", TimeSpan.FromHours(1)),
        ("1 day", TimeSpan.FromDays(1)),
        ("2 days", TimeSpan.FromDays(2)),
        ("3 days", TimeSpan.FromDays(3)),
        ("7 days", TimeSpan.FromDays(7)),
        ("14 days", TimeSpan.FromDays(14)),
        ("30 days", TimeSpan.FromDays(30)),
    ];

    private readonly string _id;

    public SendEditViewModel(SendDetail? existing, SendType type, SendPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var now = SendFormat.Now;
        var s = existing?.Summary;
        _id = s?.Id ?? "";
        Type = s?.Type ?? type;
        Name = s?.Name ?? "";
        Text = existing?.Text ?? "";
        HideText = existing?.HideText ?? false;
        Notes = existing?.Notes ?? "";
        HideEmail = s?.HideEmail ?? false;
        Disabled = s?.Disabled ?? false;
        MaxAccessCount = s?.MaxAccessCount ?? 0;
        AccessCount = s?.AccessCount ?? 0;
        HasPassword = s?.HasPassword ?? false;
        CanHideEmail = !policy.HideEmailDisabled || HideEmail;
        FileName = s?.FileName ?? "";

        var spans = s_spans.Select(x => new DateChoice(x.Label, now + (long)x.Span.TotalMilliseconds)).ToList();
        DeletionChoices = [.. spans];
        ExpirationChoices = [new DateChoice("Never", 0), .. spans.Take(5)];
        if (s is null)
        {
            _selectedDeletion = DeletionChoices[4];
            _selectedExpiration = ExpirationChoices[0];
        }
        else
        {
            // Keep the current dates unless the user picks new ones.
            _selectedDeletion = Keep(DeletionChoices, s.DeletionDate);
            _selectedExpiration = s.ExpirationDate == 0 ? ExpirationChoices[0] : Keep(ExpirationChoices, s.ExpirationDate);
        }
        OriginalName = Name;
        _baseline = Build();
    }

    /// <summary>The form as it opened, to tell whether anything was changed.</summary>
    private readonly SendDraft _baseline;

    public string Id => _id;
    public string OriginalName { get; }

    /// <summary>Changed fields; a typed password is in the page's SecureInputBox, not here.</summary>
    public bool IsDirty => !Build().Equals(_baseline);

    private static DateChoice Keep(List<DateChoice> choices, long ms)
    {
        var current = new DateChoice("Keep (" + SendFormat.Date(ms) + ")", ms);
        choices.Insert(0, current);
        return current;
    }

    public bool IsNew => _id.Length == 0;
    public string Heading => IsNew ? (IsFile ? "New file Send" : "New text Send") : "Edit Send";
    public SendType Type { get; }
    public bool IsFile => Type == SendType.File;
    public bool IsText => !IsFile;
    public bool ChooseFile => IsFile && IsNew;
    public bool ShowFileName => IsFile && !IsNew;
    public bool HasPassword { get; }
    public bool CanHideEmail { get; }
    public int AccessCount { get; }
    public bool ShowAccessCount => !IsNew;
    public string AccessCountLine => $"Opened {AccessCount} time{(AccessCount == 1 ? "" : "s")} so far";
    public string PasswordHeader => HasPassword ? "New password (leave empty to keep the current one)" : "Password (optional)";
    public List<DateChoice> DeletionChoices { get; }
    public List<DateChoice> ExpirationChoices { get; }

    [ObservableProperty]
    public partial string Name { get; set; }

    [ObservableProperty]
    public partial string Text { get; set; }

    [ObservableProperty]
    public partial bool HideText { get; set; }

    [ObservableProperty]
    public partial string Notes { get; set; }

    [ObservableProperty]
    public partial bool HideEmail { get; set; }

    [ObservableProperty]
    public partial bool Disabled { get; set; }

    [ObservableProperty]
    public partial double MaxAccessCount { get; set; }

    // Never null. The page reuses its ComboBoxes for every editor: when another editor opens, each
    // box drops its selection as its list is swapped, and x:Bind writes that "nothing" into the NEW
    // editor before showing the new editor's choice. Save would then crash on a null date.
    private DateChoice _selectedDeletion;
    private DateChoice _selectedExpiration;

    public DateChoice SelectedDeletion
    {
        get => _selectedDeletion;
        set
        {
            if (value is not null)
                SetProperty(ref _selectedDeletion, value);
        }
    }

    public DateChoice SelectedExpiration
    {
        get => _selectedExpiration;
        set
        {
            if (value is not null)
                SetProperty(ref _selectedExpiration, value);
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FileLine))]
    public partial string FilePath { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FileLine))]
    public partial string FileName { get; set; }

    public string FileLine => FileName.Length > 0 ? FileName : "No file chosen";

    [ObservableProperty]
    public partial string? Error { get; set; }

    [RelayCommand]
    private async Task PickFileAsync()
    {
        var path = await FilePickers.OpenAnyFileAsync("Choose");
        if (path is null)
            return;
        FilePath = path;
        FileName = Path.GetFileName(path);
        if (Name.Length == 0)
            Name = FileName;
    }

    public SendDraft Build() => new()
    {
        Id = _id,
        Type = Type,
        Name = Name.Trim(),
        Notes = Notes,
        Text = IsText ? Text : "",
        HideText = HideText,
        FilePath = ChooseFile ? FilePath : "",
        DeletionDate = SelectedDeletion.Ms,
        ExpirationDate = SelectedExpiration.Ms,
        MaxAccessCount = double.IsNaN(MaxAccessCount) ? 0 : (int)Math.Max(0, MaxAccessCount),
        HideEmail = HideEmail,
        Disabled = Disabled,
    };
}

public sealed partial class SendsViewModel : ObservableObject, IDisposable
{
    public SendsViewModel()
    {
        App.Vaults.ContentChanged += OnContentChanged;
    }

    private static string VaultId => App.Vaults.Current!.Id;

    /// <summary>Only Bitwarden accounts have Sends; any vault can open a link.</summary>
    public bool IsBitwarden => App.Vaults.Current?.Kind == VaultKind.Bitwarden;
    public bool IsLocal => !IsBitwarden;

    public ObservableCollection<SendRow> Sends { get; } = [];

    [ObservableProperty]
    public partial SendRow? Selected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetail), nameof(ShowEmptyPane))]
    public partial SendDetailViewModel? Detail { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetail), nameof(ShowEditor), nameof(ShowEmptyPane))]
    public partial SendEditViewModel? Editor { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCreate), nameof(PolicyNotice), nameof(HasPolicyNotice))]
    public partial SendPolicy Policy { get; set; } = new();

    [ObservableProperty]
    public partial bool IsEmpty { get; set; }

    [ObservableProperty]
    public partial string? Status { get; set; }

    public bool ShowDetail => Detail is not null && Editor is null;
    public bool ShowEditor => Editor is not null;
    public bool ShowEmptyPane => Detail is null && Editor is null;
    public string CountText => Sends.Count > 0 ? Sends.Count.ToString(CultureInfo.CurrentCulture) : "";
    public bool CanCreate => IsBitwarden && !Policy.Disabled;

    /// <summary>Whether the editor's password box has text (the page owns the box; its text never comes here).</summary>
    public Func<bool> HasTypedPassword { get; set; } = static () => false;
    public bool HasPolicyNotice => Policy.Disabled;
    public string PolicyNotice => "An organization policy turned Send off. You can still delete your existing Sends.";

    public async Task LoadAsync(string? selectId = null)
    {
        if (!IsBitwarden)
            return;
        SendList list;
        try
        {
            list = await App.Core.ListSendsAsync(VaultId);
        }
        catch (CoreException)
        {
            return; // Locked meanwhile.
        }
        Policy = list.Policy ?? new SendPolicy();
        var keep = selectId ?? Selected?.Id;
        Sends.Clear();
        foreach (var s in list.Sends)
            Sends.Add(new SendRow(s));
        IsEmpty = Sends.Count == 0;
        OnPropertyChanged(nameof(CountText));
        if (Editor is { } editor)
        {
            // The list was rebuilt under the editor: keep the edited Send highlighted.
            Selected = Sends.FirstOrDefault(s => s.Id == editor.Id && editor.Id.Length > 0);
            return;
        }
        var match = Sends.FirstOrDefault(s => s.Id == keep);
        if (match is null)
        {
            Selected = null;
            Detail = null;
        }
        else if (!ReferenceEquals(match, Selected))
        {
            Selected = match;
        }
        else
        {
            await ShowAsync(match);
        }
    }

    async partial void OnSelectedChanged(SendRow? value)
    {
        if (Editor is { } editor)
        {
            // A reload clears the selection for a moment; only picking another Send leaves the editor.
            if (value is null || (editor.Id.Length > 0 && value.Id == editor.Id))
                return;
            await LeaveEditorForAsync(editor);
            return;
        }
        Detail = null;
        if (value is not null)
            await ShowAsync(value);
    }

    /// <summary>Another Send was picked while editing: discard (asking first if anything changed) or stay.</summary>
    private async Task LeaveEditorForAsync(SendEditViewModel editor)
    {
        if (await ConfirmDiscardAsync())
        {
            if (ReferenceEquals(Editor, editor))
                Editor = null;
            Detail = null;
            if (Selected is { } row)
                await ShowAsync(row);
        }
        else if (ReferenceEquals(Editor, editor))
        {
            Selected = Sends.FirstOrDefault(s => s.Id == editor.Id && editor.Id.Length > 0);
        }
    }

    /// <summary>True when the editor can close: nothing changed, or the user chose to discard.</summary>
    public async Task<bool> ConfirmDiscardAsync()
    {
        if (Editor is not { } editor || !(editor.IsDirty || HasTypedPassword()))
            return true;
        return await Dialogs.ConfirmAsync(
            "Discard changes?",
            editor.IsNew ? "The new Send hasn't been saved." : $"Your changes to \"{editor.OriginalName}\" haven't been saved.",
            "Discard",
            destructive: true);
    }

    private async Task ShowAsync(SendRow row)
    {
        try
        {
            var detail = await App.Core.GetSendAsync(VaultId, row.Id);
            if (Selected?.Id == row.Id)
                Detail = new SendDetailViewModel(detail);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't open the Send", ex);
        }
    }

    private async void OnContentChanged(object? sender, string vaultId)
    {
        if (vaultId == App.Vaults.Current?.Id)
            await LoadAsync();
    }

    public async void ShowStatus(string text)
    {
        Status = text;
        await Task.Delay(3000);
        if (Status == text)
            Status = null;
    }

    [RelayCommand]
    private async Task NewAsync(string type)
    {
        if (!CanCreate || !await ConfirmDiscardAsync())
            return;
        Detail = null;
        Editor = new SendEditViewModel(null, type == "File" ? SendType.File : SendType.Text, Policy);
        // Nothing in the list is being edited.
        Selected = null;
    }

    [RelayCommand]
    private void Edit()
    {
        if (Detail is null || !CanCreate)
            return;
        Editor = new SendEditViewModel(Detail.Detail, Detail.Summary.Type, Policy);
    }

    /// <summary>Cancel (Esc): asks first when something was changed.</summary>
    [RelayCommand]
    private async Task CancelAsync()
    {
        if (Editor is null || !await ConfirmDiscardAsync())
            return;
        Editor = null;
        OnSelectedChanged(Selected);
    }

    // ---- the list's context menu: act on an entry without opening it ----

    public async Task EditRowAsync(SendRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (!CanCreate || !await ConfirmDiscardAsync())
            return;
        try
        {
            var detail = await App.Core.GetSendAsync(VaultId, row.Id);
            Editor = null;
            Selected = Sends.FirstOrDefault(s => s.Id == row.Id);
            Detail = new SendDetailViewModel(detail);
            Editor = new SendEditViewModel(detail, detail.Summary.Type, Policy);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't open the Send", ex);
        }
    }

    public Task CopyRowLinkAsync(SendRow row) => CopyLinkForAsync(row?.Id ?? "");

    public Task RemoveRowPasswordAsync(SendRow row) => RemovePasswordForAsync(row?.Id ?? "");

    public Task DeleteRowAsync(SendRow row) => row is null ? Task.CompletedTask : DeleteForAsync(row.Id, row.Name);

    /// <summary>Saves the editor; <paramref name="password"/> is the typed password, if any.</summary>
    public async Task SaveAsync(SecureInputBuffer? password)
    {
        if (Editor is null)
            return;
        var draft = Editor.Build();
        if (draft.Name.Length == 0)
        {
            Editor.Error = "Give the Send a name.";
            return;
        }
        if (Editor.ChooseFile && draft.FilePath.Length == 0)
        {
            Editor.Error = "Choose the file to send.";
            return;
        }
        var isNew = Editor.IsNew;
        try
        {
            var saved = await App.Core.SaveSendAsync(VaultId, draft, password);
            Editor = null;
            await LoadAsync(saved.Id);
            if (isNew && saved.Id.Length > 0)
            {
                await App.Core.CopySendLinkAsync(VaultId, saved.Id, App.Window.Hwnd, 0);
                ShowStatus("Send created; its link is on the clipboard");
            }
            else
            {
                ShowStatus("Saved");
            }
        }
        catch (CoreException ex)
        {
            if (Editor is not null)
                Editor.Error = Dialogs.Describe(ex);
        }
    }

    [RelayCommand]
    private Task CopyLinkAsync() => Detail is null ? Task.CompletedTask : CopyLinkForAsync(Detail.Summary.Id);

    private async Task CopyLinkForAsync(string id)
    {
        if (id.Length == 0)
            return;
        try
        {
            await App.Core.CopySendLinkAsync(VaultId, id, App.Window.Hwnd, 0);
            ShowStatus("Link copied");
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't copy the link", ex);
        }
    }

    [RelayCommand]
    private async Task CopyTextAsync()
    {
        if (Detail is null)
            return;
        try
        {
            var seconds = (uint)App.Settings.Current.ClipboardClearSeconds;
            await App.Core.CopyTextAsync(Detail.Detail.Text, App.Window.Hwnd, seconds, sensitive: true);
            ShowStatus("Text copied" + (seconds > 0 ? $"; clears in {seconds} s" : ""));
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't copy the text", ex);
        }
    }

    [RelayCommand]
    private Task RemovePasswordAsync() => Detail is null ? Task.CompletedTask : RemovePasswordForAsync(Detail.Summary.Id);

    private async Task RemovePasswordForAsync(string id)
    {
        if (id.Length == 0 || !CanCreate)
            return;
        if (!await Dialogs.ConfirmAsync("Remove the password?", "Anyone with the link will be able to open this Send.", "Remove password"))
            return;
        try
        {
            await App.Core.RemoveSendPasswordAsync(VaultId, id);
            await LoadAsync(id);
            ShowStatus("Password removed");
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't remove the password", ex);
        }
    }

    [RelayCommand]
    private Task DeleteAsync() => Detail is null ? Task.CompletedTask : DeleteForAsync(Detail.Summary.Id, Detail.Name);

    /// <summary>Deleting is final (the server drops it), so it always asks.</summary>
    private async Task DeleteForAsync(string id, string name)
    {
        if (!await Dialogs.ConfirmAsync("Delete this Send?", $"\"{name}\" will be deleted and its link stops working.", "Delete", destructive: true))
            return;
        try
        {
            await App.Core.DeleteSendAsync(VaultId, id);
            if (Editor?.Id == id)
                Editor = null;
            await LoadAsync();
            ShowStatus("Send deleted");
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't delete the Send", ex);
        }
    }

    [RelayCommand]
    private static async Task OpenLinkAsync() => await SendDialogs.OpenLinkAsync();

    public void Dispose()
    {
        App.Vaults.ContentChanged -= OnContentChanged;
        Detail = null;
        Editor = null;
    }
}
