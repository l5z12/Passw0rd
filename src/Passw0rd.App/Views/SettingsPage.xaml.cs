using CommunityToolkit.WinUI.Controls;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Controls;
using Passw0rd.App.Services;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Views;

/// <summary>
/// Passw0rd's own settings, the same whichever vault is open. The open vault's or account's
/// settings are on <see cref="VaultSettingsPage"/>.
/// </summary>
public sealed partial class SettingsPage : Page
{
    private static readonly (string Label, int Minutes)[] s_autoLock =
        [("1 minute", 1), ("5 minutes", 5), ("15 minutes", 15), ("30 minutes", 30), ("1 hour", 60), ("4 hours", 240), ("Never", 0)];

    private static readonly (string Label, int Seconds)[] s_clipboard =
        [("10 seconds", 10), ("20 seconds", 20), ("30 seconds", 30), ("1 minute", 60), ("2 minutes", 120), ("5 minutes", 300), ("Never", 0)];

    /// <summary>Default URI match choices (<c>UriMatch</c> numbers; 0 means base domain).</summary>
    private static readonly (string Label, int Value)[] s_uriMatch =
        [("Base domain", 0), ("Host", 2), ("Starts with", 3), ("Regular expression", 5), ("Exact", 4), ("Never", 6)];

    private bool _loading = true;
    private (string Label, int Minutes)[] _autoLock = s_autoLock;
    /// <summary>The organization limit <see cref="_autoLock"/> was made for (0: none).</summary>
    private int _autoLockLimit;

    public SettingsPage()
    {
        InitializeComponent();
        EquivalentDomainsCard.IsEnabledChanged += (_, _) => ShowDomainGroups();
        Loaded += OnLoaded;
        Unloaded += (_, _) => Unsubscribe();
    }

    private void Unsubscribe()
    {
        App.Vaults.PairedBrowsersChanged -= OnPairedBrowsersChanged;
        App.Vaults.StatusUpdated -= OnStatusUpdated;
        App.Window.Activated -= OnWindowActivated;
    }

    /// <summary>A browser was paired while Settings is open: list it at once.</summary>
    private async void OnPairedBrowsersChanged(object? sender, EventArgs e) => await ShowBrowserAsync();

    /// <summary>A sync can bring an organization policy that limits the auto-lock timeout.</summary>
    private void OnStatusUpdated(object? sender, VaultInfo info)
    {
        if (_loading || AutoLockService.PolicyLimitMinutes(App.Vaults) == _autoLockLimit)
            return;
        _loading = true;
        try
        {
            ShowAutoLock(App.Settings.Current.AutoLockMinutes);
        }
        finally
        {
            _loading = false;
        }
    }

    /// <summary>
    /// Back from Windows settings or Task Manager (Set up passkeys there, startup apps): show what
    /// changed there, and the SSH agent's key count after vaults locked or unlocked meanwhile.
    /// </summary>
    private async void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        // Closing the window shuts the core down before the last activation change arrives.
        if (_loading || args.WindowActivationState == WindowActivationState.Deactivated || CoreClient.Current is null)
            return;
        await ShowPasskeyProviderAsync();
        await ShowStartupAsync();
        await ShowSshAgentAsync();
    }

    private static VaultInfo Vault => App.Vaults.Current!;

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        Unsubscribe();
        App.Vaults.PairedBrowsersChanged += OnPairedBrowsersChanged;
        App.Vaults.StatusUpdated += OnStatusUpdated;
        App.Window.Activated += OnWindowActivated;
        var s = App.Settings.Current;
        ShowAutoLock(s.AutoLockMinutes);
        ClipboardBox.ItemsSource = s_clipboard.Select(x => x.Label).ToList();
        ClipboardBox.SelectedIndex = Math.Max(0, Array.FindIndex(s_clipboard, x => x.Seconds == s.ClipboardClearSeconds));
        LockOnSystemLock.IsOn = s.LockOnSystemLock;
        LockOnSleep.IsOn = s.LockOnSleep;
        LockOnMinimize.IsOn = s.LockOnMinimize;
        CaptureToggle.IsOn = s.CaptureProtection;
        IdleSimulatedToggle.IsOn = s.IdleCountsSimulatedInput;
        SecureDesktopToggle.IsOn = s.SecureDesktopPassword;
        SecureDesktopExpander.IsExpanded = s.SecureDesktopPassword;
        SyncSecureDesktopSubSettings(s);
        PreferHelloToggle.IsOn = s.PreferWindowsHello;
        _ = ShowSecuritySettingsNoteAsync();
        ThemeBox.SelectedItem = s.Theme;
        PasskeyAutofillToggle.IsOn = s.PasskeyAutofill;
        SshAgentToggle.IsOn = s.SshAgent;
        BrowserToggle.IsOn = s.BrowserIntegration;
        BrowserExpander.IsExpanded = s.BrowserIntegration;
        UriMatchBox.ItemsSource = s_uriMatch.Select(x => x.Label).ToList();
        UriMatchBox.SelectedIndex = Math.Max(0, Array.FindIndex(s_uriMatch, x => x.Value == s.DefaultUriMatch));
        _editingGroup = -1;
        ShowDomainGroups();
        MinimizeToTrayToggle.IsOn = s.MinimizeToTray;
        IconsToggle.IsOn = s.ShowWebsiteIcons;
        ExpiryNoticeBox.SelectedIndex = Math.Max(0, Array.IndexOf(s_expiryNoticeDays, s.ExpiryNoticeDays));
        HealthProgressBox.SelectedIndex = Math.Max(0, Array.IndexOf(s_healthProgressModes, HealthProgressMode.Normalize(s.HealthProgressDetail)));
        LanguageBox.SelectedIndex = s.Language switch { "en-US" => 1, "qps-ploc" => 2, _ => 0 };
        CloseToTrayToggle.IsOn = s.CloseToTray;
        await ShowStartupAsync();
        BuildHardeningList();
        _ = ShowSshAgentAsync();
        _ = ShowBrowserAsync();
        _ = ShowPasskeyProviderAsync();
        _loading = false;
    }

    /// <summary>About opens as a step from Settings, so Back and the menu's Settings return here.</summary>
    /// <summary>The About card (a command, so screen readers can activate it too).</summary>
    public System.Windows.Input.ICommand AboutCommand => field ??= new CommunityToolkit.Mvvm.Input.RelayCommand(OnAbout);

    private void OnAbout() =>
        Frame.Navigate(typeof(AboutPage), null, new Microsoft.UI.Xaml.Media.Animation.DrillInNavigationTransitionInfo());

    private static readonly (HardeningMeasures Measure, string Label)[] HardeningOptions =
    [
        (HardeningMeasures.DynamicCode, "Block new executable code (Arbitrary Code Guard, Release builds)"),
        (HardeningMeasures.MicrosoftSignedDlls, "Load only DLLs signed by Microsoft (Release builds)"),
        (HardeningMeasures.ImageLoad, "Load DLLs only from Windows and Passw0rd folders, never from the network"),
        (HardeningMeasures.ExtensionPoints, "Block legacy extension points (AppInit DLLs, IMEs, hooks)"),
        (HardeningMeasures.StrictHandles, "Strict handle checks"),
        (HardeningMeasures.SystemFontsOnly, "Load fonts only from the Windows fonts folder"),
        (HardeningMeasures.ProcessDacl, "Deny other programs access to Passw0rd's memory"),
        (HardeningMeasures.ThreadDacl, "Deny other programs access to Passw0rd's threads"),
        (HardeningMeasures.NoHeapInReports, "Leave memory contents out of crash reports"),
        (HardeningMeasures.HeapTerminate, "Stop on heap corruption"),
        (HardeningMeasures.DllSearch, "Safe DLL search order"),
        (HardeningMeasures.SanitizePath, "Search only Windows folders on PATH"),
        (HardeningMeasures.NoChildProcesses, "Don't let Passw0rd start programs (links open through Explorer)"),
        (HardeningMeasures.RedirectionTrust, "Don't follow folder junctions that other programs made"),
        (HardeningMeasures.SideChannel, "Isolate Passw0rd from processor side-channel attacks"),
    ];

    /// <summary>
    /// A card inside a SettingsExpander that isn't one of its Items (those the expander styles
    /// itself): the expander item look from App.xaml.
    /// </summary>
    private static SettingsCard NestedCard(string header, string? description, object content)
    {
        var card = new SettingsCard
        {
            Style = (Style)Application.Current.Resources["SettingsNestedCardStyle"],
            Header = header,
            Content = content,
        };
        if (description is not null)
            card.Description = description;
        return card;
    }

    private void BuildHardeningList()
    {
        HardeningList.Children.Clear();
        var disabled = EarlySettings.DisabledHardening();
        foreach (var (measure, label) in HardeningOptions)
        {
            var active = Program.AppliedHardening.HasFlag(measure);
            var toggle = new ToggleSwitch { IsOn = !disabled.HasFlag(measure) };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(toggle, label);
            toggle.Toggled += async (_, _) =>
            {
                if (_loading)
                    return;
                var current = EarlySettings.DisabledHardening();
                var wanted = toggle.IsOn ? current & ~measure : current | measure;
                if (await SetDisabledHardeningAsync(wanted))
                    return;
                _loading = true;
                toggle.IsOn = !EarlySettings.DisabledHardening().HasFlag(measure);
                _loading = false;
            };
            HardeningList.Children.Add(NestedCard(label, active ? null : "Not active now", toggle));
        }
    }

    /// <summary>
    /// Writes the PC-wide opt-outs with an elevated reg.exe (Windows asks for administrator
    /// permission on its secure desktop, which other programs can't click through). Returns
    /// whether the value is now <paramref name="mask"/>.
    /// </summary>
    private static async Task<bool> SetDisabledHardeningAsync(HardeningMeasures mask)
    {
        try
        {
            // Passw0rd can't start programs itself, and Windows also refuses an elevated program
            // started on its behalf, so Explorer starts reg.exe through the administrator prompt.
            await App.Core.SetHardeningOptOutsAsync((uint)mask);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't change process hardening", ex);
            return false;
        }

        // Passw0rd gets no handle to reg.exe, so watch the registry. Windows shows the prompt in
        // consent.exe: once that is gone and the value hasn't changed, the prompt was cancelled.
        var waiting = System.Diagnostics.Stopwatch.StartNew();
        var prompted = false;
        while (waiting.Elapsed < TimeSpan.FromMinutes(5))
        {
            if (EarlySettings.DisabledHardening() == mask)
                return true;
            var prompting = AdministratorPromptShowing();
            prompted |= prompting;
            if (!prompting && (prompted || waiting.Elapsed > TimeSpan.FromSeconds(5)))
            {
                // reg.exe may still be writing after the prompt closed.
                await Task.Delay(TimeSpan.FromSeconds(1));
                return EarlySettings.DisabledHardening() == mask;
            }
            await Task.Delay(250);
        }
        return EarlySettings.DisabledHardening() == mask;
    }

    private static bool AdministratorPromptShowing()
    {
        var prompts = System.Diagnostics.Process.GetProcessesByName("consent");
        foreach (var p in prompts)
            p.Dispose();
        return prompts.Length > 0;
    }

    private async Task ShowSshAgentAsync(SshAgentStatus? status = null)
    {
        try
        {
            status ??= await App.Core.SshAgentStatusAsync();
            SshAgentDetail.Text = status.Running
                ? $"Running: {status.Keys} key(s) offered from unlocked vaults. ssh asks Passw0rd before each use."
                : status.Error.Length > 0
                    ? status.Error
                    : "Offers the SSH keys of unlocked vaults to ssh and git, asking you before each use.";
        }
        catch (CoreException)
        {
            // Status is informational only.
        }
    }

    private async void OnSshAgentToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = SshAgentToggle.IsOn;
        App.Settings.Update(s => s.SshAgent = on);
        try
        {
            await ShowSshAgentAsync(await App.Core.SetSshAgentAsync(on));
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't change the SSH agent", ex);
        }
    }

    private async Task ShowBrowserAsync(BrowserIntegrationStatus? status = null)
    {
        var on = App.Settings.Current.BrowserIntegration;
        UriMatchCard.IsEnabled = EquivalentDomainsCard.IsEnabled = on;
        try
        {
            status ??= await App.Core.BrowserIntegrationStatusAsync();
        }
        catch (CoreException)
        {
            return;
        }
        BrowserDetail.Text = status.Running
            ? "On. Install the Passw0rd extension, then pair it from its toolbar button; Passw0rd asks you to check a code."
            : status.Error.Length > 0
                ? status.Error
                : "Lets the Passw0rd extension for Chrome, Edge and Firefox fill logins from unlocked vaults. Each browser is paired once.";
        PairedBrowsers.Children.Clear();
        foreach (var b in status.Browsers.OrderByDescending(b => b.LastUsed))
        {
            var used = DateTimeOffset.FromUnixTimeMilliseconds(b.LastUsed).ToLocalTime().ToString("g", System.Globalization.CultureInfo.CurrentCulture);
            var remove = new Button { Content = "Remove" };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(remove, "Remove " + b.Name);
            var id = b.ClientId;
            remove.Click += async (_, _) =>
            {
                try
                {
                    await ShowBrowserAsync(await App.Core.RemovePairedBrowserAsync(id));
                }
                catch (CoreException ex)
                {
                    await Dialogs.ErrorAsync("Couldn't remove the browser", ex);
                }
            };
            PairedBrowsers.Children.Add(NestedCard(
                b.Name,
                $"Paired browser · last used {used}" + (b.Origin.Length > 0 ? $" · {b.Origin}" : ""),
                remove));
        }
    }

    private async Task ApplyBrowserAsync()
    {
        try
        {
            await ShowBrowserAsync(await BrowserIntegration.ApplyAsync());
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't change browser integration", ex);
        }
    }

    private async void OnBrowserToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = BrowserToggle.IsOn;
        App.Settings.Update(s => s.BrowserIntegration = on);
        BrowserExpander.IsExpanded = on;
        await ApplyBrowserAsync();
    }

    private async void OnUriMatchChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || UriMatchBox.SelectedIndex < 0)
            return;
        var value = s_uriMatch[UriMatchBox.SelectedIndex].Value;
        App.Settings.Update(s => s.DefaultUriMatch = value);
        if (App.Settings.Current.BrowserIntegration)
            await ApplyBrowserAsync();
    }

    // ---- equivalent domains ----

    /// <summary>The group shown as a text field to edit (-1: none).</summary>
    private int _editingGroup = -1;

    /// <summary>A group's domains as saved ("a.com, b.com").</summary>
    private static string[] SplitDomains(string group) =>
        group.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>
    /// A typed domain as the core compares it (pages match by their registrable domain): a pasted
    /// address loses its scheme, path and port, and a leading "www." goes. Null if it isn't a domain.
    /// </summary>
    private static string? NormalizeDomain(string text)
    {
        var d = text.Trim().ToLowerInvariant();
        var scheme = d.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
            d = d[(scheme + 3)..];
        var end = d.IndexOfAny(['/', '?', '#']);
        if (end >= 0)
            d = d[..end];
        d = d[(d.LastIndexOf('@') + 1)..];
        var port = d.LastIndexOf(':');
        if (port >= 0)
            d = d[..port];
        d = d.TrimEnd('.');
        if (d.StartsWith("www.", StringComparison.Ordinal) && d.Count(c => c == '.') >= 2)
            d = d[4..];
        return (d.Contains('.') || d == "localhost") && Uri.CheckHostName(d) != UriHostNameType.Unknown ? d : null;
    }

    /// <summary>
    /// The domains typed for group <paramref name="index"/> (-1: a new group), or why they can't
    /// be saved.
    /// </summary>
    private static (List<string>? Domains, string? Error) ParseGroup(string text, int index)
    {
        var domains = new List<string>();
        foreach (var part in SplitDomains(text))
        {
            if (NormalizeDomain(part) is not { } domain)
                return (null, $"{part} isn't a domain.");
            if (!domains.Contains(domain))
                domains.Add(domain);
        }
        if (domains.Count < 2)
            return (null, "Enter at least two domains, separated by commas.");
        var groups = App.Settings.Current.EquivalentDomains;
        for (var i = 0; i < groups.Count; i++)
        {
            if (i == index)
                continue;
            var taken = SplitDomains(groups[i]).Select(NormalizeDomain).ToList();
            if (domains.FirstOrDefault(taken.Contains) is { } duplicate)
                return (null, $"{duplicate} is already in another group. Add the other domains to that group instead.");
        }
        return (domains, null);
    }

    /// <summary>
    /// Lists the groups, each as its domains with Edit and Remove, the one being edited as a text
    /// field. <paramref name="focusRow"/>: the row whose first button gets the focus (after an
    /// edit, so the keyboard stays where it was).
    /// </summary>
    private void ShowDomainGroups(int focusRow = -1)
    {
        var groups = App.Settings.Current.EquivalentDomains;
        if (_editingGroup >= groups.Count)
            _editingGroup = -1;
        DomainGroupsList.Children.Clear();
        for (var i = 0; i < groups.Count; i++)
        {
            var (row, first) = i == _editingGroup ? DomainGroupEditor(i, groups[i]) : DomainGroupRow(i, groups[i]);
            if (i == 0)
                row.BorderThickness = new Thickness(0);
            DomainGroupsList.Children.Add(row);
            if (i == focusRow)
                row.Loaded += (_, _) => first.Focus(FocusState.Programmatic);
        }
        DomainGroupsBorder.Visibility = groups.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private (Grid Row, Control First) DomainGroupRow(int index, string group)
    {
        var domains = SplitDomains(group);
        var label = string.Join(", ", domains);
        var tags = new WrapPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 3, 4, 3) };
        foreach (var domain in domains)
        {
            var text = new TextBlock { Text = domain };
            if (!EquivalentDomainsCard.IsEnabled)
                text.Style = (Style)Resources["DomainTagDisabledTextStyle"];
            tags.Children.Add(new Border { Style = (Style)Resources["DomainTagStyle"], Child = text });
        }
        var edit = DomainGroupButton("\uE70F", "Edit", "Edit group " + label, () =>
        {
            _editingGroup = index;
            ShowDomainGroups();
            return Task.CompletedTask;
        });
        var remove = DomainGroupButton("\uE74D", "Remove", "Remove group " + label, () =>
        {
            var groups = App.Settings.Current.EquivalentDomains.ToList();
            groups.RemoveAt(index);
            if (_editingGroup > index)
                _editingGroup--;
            return SaveDomainGroupsAsync(groups, Math.Min(index, groups.Count - 1));
        });
        return (DomainGroupRowGrid(tags, edit, remove), edit);
    }

    private (Grid Row, Control First) DomainGroupEditor(int index, string group)
    {
        var box = new TextBox { Text = string.Join(", ", SplitDomains(group)) };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(box, "Domains of this group");
        var error = new TextBlock { Style = (Style)Resources["FieldErrorTextStyle"], Visibility = Visibility.Collapsed };
        var editor = new StackPanel { Spacing = 4, Margin = new Thickness(0, 0, 4, 0) };
        editor.Children.Add(box);
        editor.Children.Add(error);

        Task Save()
        {
            var (domains, problem) = ParseGroup(box.Text, index);
            if (domains is null)
            {
                error.Text = problem;
                error.Visibility = Visibility.Visible;
                return Task.CompletedTask;
            }
            var groups = App.Settings.Current.EquivalentDomains.ToList();
            groups[index] = string.Join(", ", domains);
            _editingGroup = -1;
            return SaveDomainGroupsAsync(groups, index);
        }

        Task Cancel()
        {
            _editingGroup = -1;
            ShowDomainGroups(index);
            return Task.CompletedTask;
        }

        box.TextChanged += (_, _) => error.Visibility = Visibility.Collapsed;
        box.KeyDown += async (_, e) =>
        {
            if (e.Key is Windows.System.VirtualKey.Enter or Windows.System.VirtualKey.Escape)
            {
                e.Handled = true;
                await (e.Key == Windows.System.VirtualKey.Enter ? Save() : Cancel());
            }
        };
        box.Loaded += (_, _) =>
        {
            box.Focus(FocusState.Programmatic);
            box.SelectionStart = box.Text.Length;
        };
        var save = DomainGroupButton("\uE73E", "Save", "Save group", Save);
        var cancel = DomainGroupButton("\uE711", "Cancel", "Cancel editing", Cancel);
        save.VerticalAlignment = cancel.VerticalAlignment = VerticalAlignment.Top;
        return (DomainGroupRowGrid(editor, save, cancel), box);
    }

    private Grid DomainGroupRowGrid(FrameworkElement main, Button first, Button second)
    {
        var grid = new Grid { Style = (Style)Resources["DomainGroupRowStyle"] };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(first, 1);
        Grid.SetColumn(second, 2);
        grid.Children.Add(main);
        grid.Children.Add(first);
        grid.Children.Add(second);
        return grid;
    }

    private static Button DomainGroupButton(string glyph, string tooltip, string name, Func<Task> click)
    {
        var button = new Button
        {
            Style = (Style)Application.Current.Resources["SubtleButtonStyle"],
            Content = new FontIcon { Glyph = glyph, FontSize = 14 },
            Width = 32,
            Height = 32,
            Padding = new Thickness(0),
            VerticalAlignment = VerticalAlignment.Center,
        };
        ToolTipService.SetToolTip(button, tooltip);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, name);
        button.Click += async (_, _) => await click();
        return button;
    }

    private async Task SaveDomainGroupsAsync(List<string> groups, int focusRow)
    {
        App.Settings.Update(s => s.EquivalentDomains = groups);
        ShowDomainGroups(focusRow);
        if (App.Settings.Current.BrowserIntegration)
            await ApplyBrowserAsync();
    }

    private async Task AddDomainGroupAsync()
    {
        var (domains, problem) = ParseGroup(NewDomainGroupBox.Text, -1);
        if (domains is null)
        {
            NewDomainGroupError.Text = problem;
            NewDomainGroupError.Visibility = Visibility.Visible;
            return;
        }
        NewDomainGroupBox.Text = "";
        _editingGroup = -1;
        await SaveDomainGroupsAsync([.. App.Settings.Current.EquivalentDomains, string.Join(", ", domains)], -1);
    }

    private async void OnAddDomainGroup(object sender, RoutedEventArgs e) => await AddDomainGroupAsync();

    private async void OnNewDomainGroupKeyDown(object sender, Microsoft.UI.Xaml.Input.KeyRoutedEventArgs e)
    {
        if (e.Key != Windows.System.VirtualKey.Enter)
            return;
        e.Handled = true;
        await AddDomainGroupAsync();
    }

    private void OnNewDomainGroupTextChanged(object sender, TextChangedEventArgs e) =>
        NewDomainGroupError.Visibility = Visibility.Collapsed;

    /// <summary>The days each choice of <c>ExpiryNoticeBox</c> stands for (-1: off).</summary>
    private static readonly int[] s_expiryNoticeDays = [-1, 0, 3, 7, 14, 30];

    private void OnExpiryNoticeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ExpiryNoticeBox.SelectedIndex < 0)
            return;
        var days = s_expiryNoticeDays[ExpiryNoticeBox.SelectedIndex];
        App.Settings.Update(s => s.ExpiryNoticeDays = days);
    }

    private static readonly string[] s_healthProgressModes =
        [HealthProgressMode.Off, HealthProgressMode.Step, HealthProgressMode.Progress, HealthProgressMode.Log];

    private void OnHealthProgressChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || HealthProgressBox.SelectedIndex < 0)
            return;
        var mode = s_healthProgressModes[HealthProgressBox.SelectedIndex];
        App.Settings.Update(s => s.HealthProgressDetail = mode);
    }

    private void OnIconsToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = IconsToggle.IsOn;
        App.Settings.Update(s => s.ShowWebsiteIcons = on);
        if (!on)
            IconCache.Reset();
        App.Vaults.NotifyContentChanged(Vault.Id);
    }

    private async void OnClearIcons(object sender, RoutedEventArgs e)
    {
        try
        {
            await App.Core.ClearIconCacheAsync();
            IconCache.Reset();
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't clear the icons", ex);
        }
    }

    private void OnLanguageChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading)
            return;
        var language = LanguageBox.SelectedIndex switch { 1 => "en-US", 2 => "qps-ploc", _ => "" };
        App.Settings.Update(s => s.Language = language);
    }

    private void OnTrayToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var (minimize, close) = (MinimizeToTrayToggle.IsOn, CloseToTrayToggle.IsOn);
        App.Settings.Update(s =>
        {
            s.MinimizeToTray = minimize;
            s.CloseToTray = close;
        });
    }

    /// <summary>The user can also turn it off in Task Manager › Startup apps.</summary>
    private async Task ShowStartupAsync()
    {
        bool on;
        try
        {
            on = await StartupService.IsEnabledAsync();
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            StartupToggle.IsEnabled = false;
            return;
        }
        var loading = _loading;
        _loading = true;
        StartupToggle.IsOn = on;
        _loading = loading;
    }

    private async void OnStartupToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var (enabled, reason) = await StartupService.SetAsync(StartupToggle.IsOn);
        _loading = true;
        StartupToggle.IsOn = enabled;
        _loading = false;
        if (reason is not null)
            StartupDetail.Text = reason;
    }

    /// <summary>
    /// Offers only timeouts within the strictest organization limit of the unlocked accounts
    /// (auto-lock enforces that limit whatever the saved setting is).
    /// </summary>
    private void ShowAutoLock(int saved)
    {
        var limit = _autoLockLimit = AutoLockService.PolicyLimitMinutes(App.Vaults);
        _autoLock = limit > 0 ? [.. s_autoLock.Where(x => x.Minutes > 0 && x.Minutes <= limit)] : s_autoLock;
        if (_autoLock.Length == 0)
            _autoLock = [($"{limit} minutes", limit)];
        AutoLockBox.ItemsSource = _autoLock.Select(x => x.Label).ToList();
        var effective = limit > 0 && (saved == 0 || saved > limit) ? _autoLock[^1].Minutes : saved;
        AutoLockBox.SelectedIndex = Math.Max(0, Array.FindIndex(_autoLock, x => x.Minutes == effective));
        AutoLockPolicy.Visibility = limit > 0 ? Visibility.Visible : Visibility.Collapsed;
        AutoLockPolicy.Text = limit > 0 ? $"An organization policy allows at most {limit} minutes." : "";
    }

    private async Task ShowSecuritySettingsNoteAsync()
    {
        var confirms = false;
        try
        {
            confirms = (await App.Core.GetHelloStatusAsync()).ConfirmsApprovals;
        }
        catch (CoreException)
        {
            // Unknown: say nothing reassuring.
        }
        SecuritySettingsNote.Text = confirms
            ? "Windows Hello confirms changes to these settings, so other programs can't weaken them."
            : "Without Windows Hello, other programs running as you could change these settings.";
    }

    private int _savingProtected;

    private void SetProtectedControlsEnabled(bool enabled)
    {
        var s = App.Settings.Current;
        AutoLockBox.IsEnabled = enabled;
        ClipboardBox.IsEnabled = enabled;
        LockOnSystemLock.IsEnabled = enabled;
        LockOnSleep.IsEnabled = enabled;
        LockOnMinimize.IsEnabled = enabled;
        CaptureToggle.IsEnabled = enabled;
        IdleSimulatedToggle.IsEnabled = enabled;
        SecureDesktopToggle.IsEnabled = enabled;
        var subEnabled = enabled && s.SecureDesktopPassword;
        SecureDesktopUnlockCard.IsEnabled = SecureDesktopVerifyCard.IsEnabled = SecureDesktopRecoveryCard.IsEnabled = subEnabled;
    }

    /// <summary>
    /// Saves a security setting; Windows Hello confirms it when set up. If it isn't saved
    /// (cancelled or failed), <paramref name="revert"/> puts the control back.
    /// </summary>
    private async Task<bool> SaveProtectedAsync(Action<AppSettings> change, Action revert)
    {
        _savingProtected++;
        SetProtectedControlsEnabled(false);
        try
        {
            var (saved, error) = await App.Settings.UpdateProtectedAsync(change);
            if (saved)
                return true;
            _loading = true;
            try
            {
                revert();
            }
            finally
            {
                _loading = false;
            }
            if (error is not null)
                await Dialogs.InfoAsync("Setting not changed", error);
            return false;
        }
        finally
        {
            _savingProtected--;
            if (_savingProtected == 0)
                SetProtectedControlsEnabled(true);
        }
    }

    private async void OnAutoLockChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || AutoLockBox.SelectedIndex < 0)
            return;
        var minutes = _autoLock[AutoLockBox.SelectedIndex].Minutes;
        await SaveProtectedAsync(s => s.AutoLockMinutes = minutes, () => ShowAutoLock(App.Settings.Current.AutoLockMinutes));
    }

    private async void OnClipboardChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ClipboardBox.SelectedIndex < 0)
            return;
        var seconds = s_clipboard[ClipboardBox.SelectedIndex].Seconds;
        await SaveProtectedAsync(
            s => s.ClipboardClearSeconds = seconds,
            () => ClipboardBox.SelectedIndex = Math.Max(0, Array.FindIndex(s_clipboard, x => x.Seconds == App.Settings.Current.ClipboardClearSeconds)));
        // The browser extension's copies clear after the same time.
        if (App.Settings.Current.BrowserIntegration)
            await BrowserIntegration.ApplyAsync();
    }

    private async void OnToggleSetting(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var (system, sleep, minimize) = (LockOnSystemLock.IsOn, LockOnSleep.IsOn, LockOnMinimize.IsOn);
        await SaveProtectedAsync(
            s =>
            {
                s.LockOnSystemLock = system;
                s.LockOnSleep = sleep;
                s.LockOnMinimize = minimize;
            },
            () =>
            {
                var s = App.Settings.Current;
                LockOnSystemLock.IsOn = s.LockOnSystemLock;
                LockOnSleep.IsOn = s.LockOnSleep;
                LockOnMinimize.IsOn = s.LockOnMinimize;
            });
    }

    private async void OnIdleSimulatedToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = IdleSimulatedToggle.IsOn;
        await SaveProtectedAsync(s => s.IdleCountsSimulatedInput = on, () => IdleSimulatedToggle.IsOn = App.Settings.Current.IdleCountsSimulatedInput);
    }

    private void SyncSecureDesktopSubSettings(AppSettings s)
    {
        var wasLoading = _loading;
        _loading = true;
        try
        {
            SecureDesktopUnlockToggle.IsOn = s.SecureDesktopUnlock;
            SecureDesktopVerifyToggle.IsOn = s.SecureDesktopVerify;
            SecureDesktopRecoveryToggle.IsOn = s.SecureDesktopRecoveryKey;
            SecureDesktopUnlockCard.IsEnabled = SecureDesktopVerifyCard.IsEnabled = SecureDesktopRecoveryCard.IsEnabled = _savingProtected == 0 && s.SecureDesktopPassword;
        }
        finally
        {
            _loading = wasLoading;
        }
    }

    private async void OnSecureDesktopToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = SecureDesktopToggle.IsOn;
        await SaveProtectedAsync(
            s => s.SecureDesktopPassword = on,
            () =>
            {
                var s = App.Settings.Current;
                SecureDesktopToggle.IsOn = s.SecureDesktopPassword;
                SyncSecureDesktopSubSettings(s);
            });
        var current = App.Settings.Current;
        SyncSecureDesktopSubSettings(current);
        SecureDesktopExpander.IsExpanded = current.SecureDesktopPassword;
    }

    private async void OnSecureDesktopSubToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var unlock = SecureDesktopUnlockToggle.IsOn;
        var verify = SecureDesktopVerifyToggle.IsOn;
        var recovery = SecureDesktopRecoveryToggle.IsOn;
        await SaveProtectedAsync(
            s =>
            {
                s.SecureDesktopUnlock = unlock;
                s.SecureDesktopVerify = verify;
                s.SecureDesktopRecoveryKey = recovery;
            },
            () => SyncSecureDesktopSubSettings(App.Settings.Current));
    }

    private void OnPreferHelloToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = PreferHelloToggle.IsOn;
        App.Settings.Update(s => s.PreferWindowsHello = on);
    }

    // ---- passkey provider ----

    private PasskeyProviderStatus? _passkeys;

    private async Task ShowPasskeyProviderAsync()
    {
        try
        {
            _passkeys = await App.Core.PasskeyProviderStatusAsync();
        }
        catch (CoreException ex)
        {
            PasskeyStatus.Text = Dialogs.Describe(ex);
            return;
        }
        var s = _passkeys;
        PasskeyRegisterButton.Visibility = PasskeySettingsButton.Visibility = s.Available ? Visibility.Visible : Visibility.Collapsed;
        PasskeyAutofillRow.Visibility = s.Registered ? Visibility.Visible : Visibility.Collapsed;
        PasskeyRegisterButton.Content = s.Registered ? "Remove" : "Set up";
        PasskeyStatus.Text = s switch
        {
            { Available: false } => "This version of Windows can't use other apps for passkeys. Windows 11 with the latest updates can.",
            { Registered: false } => "Off. Set up adds Passw0rd to Windows' passkey providers; then turn it on in Windows settings.",
            { Enabled: false } => "Added to Windows, but turned off. Turn Passw0rd on in Windows settings (Passkeys › Advanced options).",
            _ => "On. Browsers and apps can save passkeys to your vaults and sign in with them.",
        };
    }

    private async void OnPasskeyRegister(object sender, RoutedEventArgs e)
    {
        if (_passkeys is not { } s)
            return;
        PasskeyRegisterButton.IsEnabled = false;
        try
        {
            if (s.Registered)
            {
                if (!await Dialogs.ConfirmAsync("Remove Passw0rd as a passkey provider?",
                        "Browsers and apps stop offering Passw0rd for passkeys. The passkeys stay in your vaults.", "Remove"))
                    return;
                await App.Core.PasskeyProviderRegisterAsync(false, "", "");
            }
            else
            {
                var logo = Convert.ToBase64String(await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "Assets", "PasskeyLogo.svg")));
                await App.Core.PasskeyProviderRegisterAsync(true, logo, logo);
                await App.Core.PasskeyAutofillAsync(App.Settings.Current.PasskeyAutofill);
            }
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Passkeys", ex);
        }
        catch (IOException ex)
        {
            await Dialogs.ErrorAsync("Passkeys", ex);
        }
        finally
        {
            PasskeyRegisterButton.IsEnabled = true;
            await ShowPasskeyProviderAsync();
        }
    }

    private async void OnPasskeyWindowsSettings(object sender, RoutedEventArgs e)
    {
        await Links.OpenAsync(new Uri("ms-settings:passkeys-advancedoptions"));
    }

    private async void OnPasskeyAutofillToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = PasskeyAutofillToggle.IsOn;
        App.Settings.Update(s => s.PasskeyAutofill = on);
        try
        {
            await App.Core.PasskeyAutofillAsync(on);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Passkeys", ex);
        }
    }

    private async void OnCaptureToggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
            return;
        var on = CaptureToggle.IsOn;
        if (await SaveProtectedAsync(s => s.CaptureProtection = on, () => CaptureToggle.IsOn = App.Settings.Current.CaptureProtection))
            App.Window.SetCaptureProtection(on);
    }

    private void OnThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ThemeBox.SelectedItem is not string theme)
            return;
        App.Settings.Update(s => s.Theme = theme);
        ThemeService.Apply(theme);
    }
}
