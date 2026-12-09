using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.ViewModels;

public sealed record HistoryRow(string Value, long Created)
{
    public string When => DateTimeOffset.FromUnixTimeMilliseconds(Created).ToLocalTime().ToString("t", CultureInfo.CurrentCulture);
}

public sealed partial class GeneratorViewModel : ObservableObject
{
    private bool _loading = true;

    public GeneratorViewModel()
    {
        var g = App.Settings.Current.Generator;
        KindIndex = g.Kind switch { "passphrase" => 1, "username" => 2, _ => 0 };
        Length = g.Length;
        Uppercase = g.Uppercase;
        Lowercase = g.Lowercase;
        Numbers = g.Numbers;
        Special = g.Special;
        MinNumbers = g.MinNumbers;
        MinSpecial = g.MinSpecial;
        AvoidAmbiguous = g.AvoidAmbiguous;
        Words = g.Words;
        Separator = g.Separator;
        Capitalize = g.Capitalize;
        IncludeNumber = g.IncludeNumber;
        UsernameKindIndex = g.UsernameKind switch { "plus" => 1, "catchall" => 2, _ => 0 };
        Email = g.UsernameEmail;
        Domain = g.UsernameDomain;
        ApplyPolicy();
        _loading = false;
        PropertyChanged += OnOptionChanged;
        History.CollectionChanged += (_, _) =>
        {
            OnPropertyChanged(nameof(HasHistory));
            OnPropertyChanged(nameof(HistoryEmpty));
            ClearHistoryCommand.NotifyCanExecuteChanged();
        };
    }

    /// <summary>The current account's generator policy (Bitwarden organizations), if any.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPolicy), nameof(PolicyNotice), nameof(PasswordAllowed), nameof(PassphraseAllowed),
        nameof(MinLength), nameof(MinWords), nameof(MinNumbersFloor), nameof(MinSpecialFloor),
        nameof(UppercaseEditable), nameof(LowercaseEditable), nameof(NumbersEditable), nameof(SpecialEditable),
        nameof(CapitalizeEditable), nameof(IncludeNumberEditable))]
    public partial GeneratorPolicy? Policy { get; private set; } = CurrentPolicy();

    private static GeneratorPolicy? CurrentPolicy() =>
        App.Vaults.Current is { Kind: VaultKind.Bitwarden, Policy.Generator: { } p } ? p : null;

    /// <summary>
    /// Takes the account's policy again (a sync may have brought a new one). Returns whether it
    /// changed; the options are then raised to its minimums, so generate again.
    /// </summary>
    public bool RefreshPolicy()
    {
        var policy = CurrentPolicy();
        if (Equals(policy, Policy))
            return false;
        _loading = true;
        try
        {
            Policy = policy;
            ApplyPolicy();
        }
        finally
        {
            _loading = false;
        }
        return true;
    }

    public bool HasPolicy => Policy is not null;
    public string PolicyNotice => $"An organization policy of {App.Vaults.Current?.AccountEmail} sets minimums for some of these options.";
    public bool PasswordAllowed => Policy?.OverrideType != "passphrase";
    public bool PassphraseAllowed => Policy?.OverrideType != "password";
    public double MinLength => Math.Max(5.0, Policy?.MinLength ?? 0);
    public double MinWords => Math.Max(3.0, Policy?.MinWords ?? 0);
    public double MinNumbersFloor => Policy?.MinNumbers ?? 0;
    public double MinSpecialFloor => Policy?.MinSpecial ?? 0;
    public bool UppercaseEditable => Policy?.UseUpper != true;
    public bool LowercaseEditable => Policy?.UseLower != true;
    public bool NumbersEditable => Policy is not { UseNumbers: true } and not { MinNumbers: > 0 };
    public bool SpecialEditable => Policy is not { UseSpecial: true } and not { MinSpecial: > 0 };
    public bool CapitalizeEditable => Policy?.Capitalize != true;
    public bool IncludeNumberEditable => Policy?.IncludeNumber != true;

    /// <summary>Raises the saved options to the policy's minimums (the core does the same).</summary>
    private void ApplyPolicy()
    {
        if (Policy is not { } p)
            return;
        if (!PasswordAllowed && KindIndex == 0)
            KindIndex = 1;
        if (!PassphraseAllowed && KindIndex == 1)
            KindIndex = 0;
        Length = Math.Max(Length, MinLength);
        Uppercase |= p.UseUpper;
        Lowercase |= p.UseLower;
        Numbers |= !NumbersEditable;
        Special |= !SpecialEditable;
        MinNumbers = Math.Max(MinNumbers, MinNumbersFloor);
        MinSpecial = Math.Max(MinSpecial, MinSpecialFloor);
        Words = Math.Max(Words, MinWords);
        Capitalize |= p.Capitalize;
        IncludeNumber |= p.IncludeNumber;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPassword), nameof(IsPassphrase), nameof(IsUsername))]
    public partial int KindIndex { get; set; }

    public bool IsPassword => KindIndex == 0;
    public bool IsPassphrase => KindIndex == 1;
    public bool IsUsername => KindIndex == 2;

    [ObservableProperty] public partial double Length { get; set; }
    [ObservableProperty] public partial bool Uppercase { get; set; }
    [ObservableProperty] public partial bool Lowercase { get; set; }
    [ObservableProperty] public partial bool Numbers { get; set; }
    [ObservableProperty] public partial bool Special { get; set; }
    [ObservableProperty] public partial double MinNumbers { get; set; }
    [ObservableProperty] public partial double MinSpecial { get; set; }
    [ObservableProperty] public partial bool AvoidAmbiguous { get; set; }
    [ObservableProperty] public partial double Words { get; set; }
    [ObservableProperty] public partial string Separator { get; set; } = "-";
    [ObservableProperty] public partial bool Capitalize { get; set; }
    [ObservableProperty] public partial bool IncludeNumber { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsEmail), nameof(NeedsDomain))]
    public partial int UsernameKindIndex { get; set; }

    public bool NeedsEmail => UsernameKindIndex == 1;
    public bool NeedsDomain => UsernameKindIndex == 2;

    [ObservableProperty] public partial string Email { get; set; } = "";
    [ObservableProperty] public partial string Domain { get; set; } = "";

    [ObservableProperty] public partial string Value { get; set; } = "";
    [ObservableProperty] public partial string Strength { get; set; } = "";
    [ObservableProperty] public partial string? Error { get; set; }
    [ObservableProperty] public partial string? Status { get; set; }

    public ObservableCollection<HistoryRow> History { get; } = [];

    /// <summary>For the History expander: its rows, or a note instead of an empty band.</summary>
    public bool HasHistory => History.Count > 0;
    public bool HistoryEmpty => History.Count == 0;

    private static readonly HashSet<string> s_outputs = [nameof(Value), nameof(Strength), nameof(Error), nameof(Status), nameof(IsPassword), nameof(IsPassphrase), nameof(IsUsername), nameof(NeedsEmail), nameof(NeedsDomain), nameof(HasHistory), nameof(HistoryEmpty)];

    private async void OnOptionChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_loading || s_outputs.Contains(e.PropertyName ?? ""))
            return;
        Persist();
        await GenerateAsync();
    }

    private void Persist() => App.Settings.Update(s =>
    {
        var g = s.Generator;
        g.Kind = KindIndex switch { 1 => "passphrase", 2 => "username", _ => "password" };
        g.Length = (int)Length;
        g.Uppercase = Uppercase;
        g.Lowercase = Lowercase;
        g.Numbers = Numbers;
        g.Special = Special;
        g.MinNumbers = (int)MinNumbers;
        g.MinSpecial = (int)MinSpecial;
        g.AvoidAmbiguous = AvoidAmbiguous;
        g.Words = (int)Words;
        g.Separator = Separator;
        g.Capitalize = Capitalize;
        g.IncludeNumber = IncludeNumber;
        g.UsernameKind = UsernameKindIndex switch { 1 => "plus", 2 => "catchall", _ => "word" };
        g.UsernameEmail = Email;
        g.UsernameDomain = Domain;
    });

    private GenerateRequest BuildRequest()
    {
        var request = BuildOptions();
        request.VaultId = App.Vaults.Current?.Id ?? "";
        return request;
    }

    private GenerateRequest BuildOptions() => KindIndex switch
    {
        1 => new GenerateRequest { Passphrase = new PassphraseOptions { Words = (uint)Words, Separator = Separator, Capitalize = Capitalize, IncludeNumber = IncludeNumber } },
        2 => new GenerateRequest
        {
            Username = UsernameKindIndex switch
            {
                1 => new UsernameOptions { PlusAddressed = new PlusAddressedEmail { Email = Email } },
                2 => new UsernameOptions { CatchAll = new CatchAllEmail { Domain = Domain } },
                _ => new UsernameOptions { RandomWord = new RandomWordUsername { Capitalize = Capitalize, IncludeNumber = IncludeNumber } },
            },
        },
        _ => new GenerateRequest
        {
            Password = new PasswordOptions
            {
                Length = (uint)Length, Uppercase = Uppercase, Lowercase = Lowercase, Numbers = Numbers, Special = Special,
                MinNumbers = (uint)MinNumbers, MinSpecial = (uint)MinSpecial, AvoidAmbiguous = AvoidAmbiguous,
            },
        },
    };

    [RelayCommand]
    public async Task GenerateAsync()
    {
        try
        {
            var g = await App.Core.GenerateAsync(BuildRequest());
            Value = g.Value;
            Error = null;
            Strength = KindIndex == 2 ? "" : g.EntropyBits switch
            {
                >= 100 => $"Very strong · {g.EntropyBits:0} bits",
                >= 75 => $"Strong · {g.EntropyBits:0} bits",
                >= 50 => $"Fair · {g.EntropyBits:0} bits",
                _ => $"Weak · {g.EntropyBits:0} bits",
            };
            await LoadHistoryAsync();
        }
        catch (CoreException ex)
        {
            Error = Dialogs.Describe(ex);
        }
    }

    public async Task LoadHistoryAsync()
    {
        var entries = await App.Core.GetGeneratorHistoryAsync();
        History.Clear();
        foreach (var e in entries)
            History.Add(new HistoryRow(e.Value, e.Created));
    }

    [RelayCommand]
    private async Task CopyAsync()
    {
        if (Value.Length == 0)
            return;
        await CopyValueAsync(Value);
        var seconds = App.Settings.Current.ClipboardClearSeconds;
        Status = "Copied" + (seconds > 0 ? $"; clears in {seconds} s" : "");
        var shown = Status;
        await Task.Delay(3000);
        if (Status == shown)
            Status = null;
    }

    private static async Task CopyValueAsync(string value)
    {
        if (value.Length > 0)
            await App.Core.CopyTextAsync(value, App.Window.Hwnd, (uint)App.Settings.Current.ClipboardClearSeconds, sensitive: true);
    }

    [RelayCommand(CanExecute = nameof(HasHistory))]
    private async Task ClearHistoryAsync()
    {
        await App.Core.ClearGeneratorHistoryAsync();
        History.Clear();
    }
}
