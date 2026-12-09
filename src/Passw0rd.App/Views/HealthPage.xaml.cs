using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Navigation;
using Passw0rd.App.Models;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>One count of the health summary (also a filter for the list).</summary>
public sealed class HealthSummary(HealthIssueKind kind, string glyph, int count, bool checkedNow, string label, Brush brush)
{
    public HealthIssueKind Kind { get; } = kind;
    public string Glyph { get; } = glyph;

    /// <summary>False for an optional check that was off: no count rather than a reassuring 0.</summary>
    public bool Checked { get; } = checkedNow;

    public string Count { get; } = checkedNow ? count.ToString(CultureInfo.CurrentCulture) : "—";
    public string Label { get; } = checkedNow ? label : label + ": not checked";
    public Brush Brush { get; } = brush;
    public string AutomationName => Checked ? $"{Label}: {Count}" : Label;

    /// <summary>What a GridView item is called by screen readers (and UI tests).</summary>
    public override string ToString() => AutomationName;
}

public sealed class HealthRow(HealthEntry entry)
{
    public HealthEntry Entry { get; } = entry;
    public string Id => Entry.Item.Id;
    public string Name => Entry.Item.Name;
    public string Subtitle => Entry.Item.Subtitle;
    public string Glyph => ItemTypes.Glyph(Entry.Item.Type);
    public string Issues => string.Join(" · ", Entry.Issues.Select(HealthPage.Describe));
}

/// <summary>
/// The last check, kept by the shell while the vault is open: opening an item from the list and
/// coming back (Back, or Health in the menu) shows the same results instead of an empty page.
/// </summary>
public sealed class HealthState
{
    public HealthReport? Report { get; private set; }
    public bool CheckedExposed { get; private set; }
    public bool CheckedTwoFactor { get; private set; }
    public DateTimeOffset CheckedAt { get; private set; }
    public HealthIssueKind? Filter { get; set; }

    /// <summary>The vault changed after the check, so fixed items may still be listed.</summary>
    public bool ChangedSince { get; private set; }

    public event EventHandler? Changed;

    public void Set(HealthReport report, bool exposed, bool twoFactor)
    {
        Report = report;
        CheckedExposed = exposed;
        CheckedTwoFactor = twoFactor;
        CheckedAt = DateTimeOffset.Now;
        Filter = null;
        ChangedSince = false;
    }

    public void MarkChanged()
    {
        if (Report is null || ChangedSince)
            return;
        ChangedSince = true;
        Changed?.Invoke(this, EventArgs.Empty);
    }
}

/// <summary>Vault health: weak, reused, exposed and old passwords, insecure sites, missing two-step login.</summary>
public sealed partial class HealthPage : Page
{
    private HealthState _state = new();
    private bool _updatingCards;
    private const double MinCardWidth = 180;
    private const double CardSpacing = 8;

    public HealthPage()
    {
        InitializeComponent();
        // The card for the filter in use, once the cards exist on screen.
        Loaded += (_, _) => SelectCard(_state.Filter);
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        var vault = App.Vaults.Current;
        BreachPanel.Visibility = vault?.Kind == VaultKind.Bitwarden ? Visibility.Visible : Visibility.Collapsed;
        BreachEmail.Text = vault?.AccountEmail ?? "";

        _state = e.Parameter as HealthState ?? new HealthState();
        _state.Changed += OnStateChanged;
        if (_state.Report is not null)
        {
            ExposedBox.IsChecked = _state.CheckedExposed;
            TwoFactorBox.IsChecked = _state.CheckedTwoFactor;
            Show();
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        _state.Changed -= OnStateChanged;
    }

    private void OnStateChanged(object? sender, EventArgs e) => DispatcherQueue.TryEnqueue(Show);

    internal static string Describe(HealthIssue i) => i.Kind switch
    {
        HealthIssueKind.Weak => i.Value == 0 ? "Very weak password" : "Weak password",
        HealthIssueKind.Reused => $"Password used by {i.Value} items",
        HealthIssueKind.Exposed => $"Password seen {i.Value:N0} times in data breaches",
        HealthIssueKind.Old => $"Password unchanged for {Plural(i.Value / 365, "year")}",
        HealthIssueKind.InsecureUri => "Website without HTTPS: " + i.Detail,
        HealthIssueKind.MissingTwoFactor => $"{i.Detail} supports two-step login",
        HealthIssueKind.Expired => i.Value == 0 ? "Expired today" : $"Expired {Plural(i.Value, "day")} ago",
        HealthIssueKind.Expiring => i.Value <= 1 ? "Expires within a day" : $"Expires in {i.Value} days",
        _ => "",
    };

    private static string Plural(ulong count, string word) =>
        count == 1 ? $"1 {word}" : string.Create(CultureInfo.CurrentCulture, $"{count:N0} {word}s");

    private static Brush Res(string key) => (Brush)Application.Current.Resources[key];

    private async void OnRun(object sender, RoutedEventArgs e)
    {
        if (App.Vaults.Current is not { Unlocked: true } vault)
            return;
        var exposed = ExposedBox.IsChecked == true;
        var twoFactor = TwoFactorBox.IsChecked == true;
        RunButton.IsEnabled = false;
        Busy.IsActive = true;
        try
        {
            var report = await App.Core.HealthReportAsync(vault.Id, exposed, twoFactor);
            _state.Set(report, exposed, twoFactor);
            BuildCards();
            Show();
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't check the vault", ex);
        }
        finally
        {
            RunButton.IsEnabled = true;
            Busy.IsActive = false;
        }
    }

    private List<HealthSummary> Cards => SummaryView.ItemsSource as List<HealthSummary> ?? [];

    private void BuildCards()
    {
        if (_state.Report is not { } r)
            return;
        var critical = Res("SystemFillColorCriticalBrush");
        var caution = Res("SystemFillColorCautionBrush");
        var neutral = Res("TextFillColorSecondaryBrush");
        _updatingCards = true;
        try
        {
            var cards = new List<HealthSummary>
            {
                new(HealthIssueKind.Expired, "\uE787", (int)r.Expired, true, "Expired", critical),
                new(HealthIssueKind.Exposed, "\uE7BA", (int)r.Exposed, _state.CheckedExposed, "Exposed", critical),
                new(HealthIssueKind.Reused, "\uE8C8", (int)r.Reused, true, "Reused", caution),
                new(HealthIssueKind.Weak, "\uE72E", (int)r.Weak, true, "Weak", caution),
                new(HealthIssueKind.Old, "\uE823", (int)r.Old, true, "Older than a year", neutral),
                new(HealthIssueKind.InsecureUri, "\uE785", (int)r.Insecure, true, "Websites without HTTPS", neutral),
                new(HealthIssueKind.MissingTwoFactor, "\uE8D7", (int)r.MissingTwoFactor, _state.CheckedTwoFactor,
                    _state.CheckedTwoFactor ? "Could use two-step login" : "Two-step login", neutral),
                new(HealthIssueKind.Expiring, "\uE916", (int)r.Expiring, true, "Expire within 30 days", neutral),
            };
            // Bitwarden items have no expiry date.
            if (App.Vaults.Current?.Kind == VaultKind.Bitwarden)
                cards.RemoveAll(c => c.Kind is HealthIssueKind.Expired or HealthIssueKind.Expiring);
            SummaryView.ItemsSource = cards;
        }
        finally
        {
            _updatingCards = false;
        }
    }

    private void SelectCard(HealthIssueKind? kind)
    {
        var index = kind is null ? -1 : Cards.FindIndex(c => c.Kind == kind);
        _updatingCards = true;
        try
        {
            SummaryView.SelectedIndex = index;
        }
        finally
        {
            _updatingCards = false;
        }
    }

    private void Show()
    {
        if (_state.Report is not { } r)
            return;
        if (SummaryView.ItemsSource is null)
            BuildCards();
        ResultPanel.Visibility = Visibility.Visible;
        CheckedText.Text = $"{Plural(r.Checked, "password")} checked at {_state.CheckedAt.ToString("t", CultureInfo.CurrentCulture)}";
        StaleNote.Visibility = _state.ChangedSince ? Visibility.Visible : Visibility.Collapsed;
        Notes.Message = string.Join("\n", r.Notes);
        Notes.IsOpen = r.Notes.Count > 0;
        Notes.Visibility = r.Notes.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        var filter = _state.Filter;
        var card = Cards.FirstOrDefault(c => c.Kind == filter);
        var rows = r.Entries
            .Where(en => filter is null || en.Issues.Any(i => i.Kind == filter))
            .Select(en => new HealthRow(en))
            .ToList();
        ListHeader.Text = card is null ? "Items to look at" : card.Label;
        ShowAllLink.Visibility = card is null ? Visibility.Collapsed : Visibility.Visible;
        RowList.ItemsSource = rows;
        AllGood.Text = card is { Checked: false }
            ? "This check was off. Tick it above and check again."
            : card is null ? "Nothing to fix." : "Nothing to fix here.";
        AllGood.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnSummarySelected(object sender, SelectionChangedEventArgs e)
    {
        if (_updatingCards)
            return;
        _state.Filter = (SummaryView.SelectedItem as HealthSummary)?.Kind;
        Show();
    }

    /// <summary>The cards share each row evenly, at least <see cref="MinCardWidth"/> wide.</summary>
    private void OnSummarySizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (SummaryView.ItemsPanelRoot is not ItemsWrapGrid grid)
            return;
        // Each card carries 8 px of spacing on its right; the GridView reaches 8 px past the page.
        var width = e.NewSize.Width;
        var columns = Math.Max(1, (int)(width / (MinCardWidth + CardSpacing)));
        var itemWidth = Math.Floor(width / columns);
        if (itemWidth == grid.ItemWidth)
            return;
        grid.ItemWidth = itemWidth;
        // The panel re-arranges but keeps the cards' old measure (text trimmed for the old width).
        for (var i = 0; i < SummaryView.Items.Count; i++)
            (SummaryView.ContainerFromIndex(i) as UIElement)?.InvalidateMeasure();
    }

    private void OnShowAll(object sender, RoutedEventArgs e)
    {
        _state.Filter = null;
        SelectCard(null);
        Show();
    }

    private void OnRowClick(object sender, ItemClickEventArgs e)
    {
        // Back (the button above the item list, Alt+Left, or Health in the menu) returns here.
        if (e.ClickedItem is HealthRow row)
            Frame.Navigate(typeof(ItemsPage), new ItemsQuery("All items", new ItemFilter(), row.Id), new SuppressNavigationTransitionInfo());
    }

    private async void OnBreaches(object sender, RoutedEventArgs e)
    {
        if (App.Vaults.Current is not { Kind: VaultKind.Bitwarden, Unlocked: true } vault)
            return;
        BreachText.Text = "Checking…";
        try
        {
            var report = await App.Core.BreachReportAsync(vault.Id, BreachEmail.Text);
            BreachText.Text = report.Breaches.Count == 0
                ? $"{report.Username} was not found in known data breaches."
                : $"{report.Username} appears in {report.Breaches.Count} breaches:\n\n" + string.Join("\n\n", report.Breaches.Select(b =>
                    $"{b.Title} ({b.Domain}, {b.BreachDate}): {b.PwnCount:N0} accounts. Data: {string.Join(", ", b.DataClasses)}.\n{b.Description}"));
        }
        catch (CoreException ex)
        {
            BreachText.Text = Dialogs.Describe(ex);
        }
    }
}
