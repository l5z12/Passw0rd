using System.ComponentModel;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Passw0rd.App.Services;
using Passw0rd.App.ViewModels;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;
using Windows.Foundation;
using Windows.Graphics;
using Windows.System;

namespace Passw0rd.App.Views;

/// <summary>
/// The shell's title bar: back and menu buttons, icon and title on the left; search, centred on the
/// window; the vault menu and Lock against the caption buttons.
/// </summary>
public sealed partial class ShellPage
{
    /// <summary>Below this window width the vault button shows only its provider icon.</summary>
    private const double VaultNameMinWindowWidth = 900;

    private const double SearchPreferredWidth = 400;
    private const double SearchMinWidth = 200;
    private const double TitleBarGap = 16;

    private bool _syncing;
    private ItemsPage? _itemsPage;
    private XamlRoot? _xamlRoot;
    private RectInt32[] _passthrough = [];

    internal static string ProviderGlyph(VaultKind kind) => kind switch
    {
        VaultKind.Bitwarden => "\uE753",
        VaultKind.Kdbx => "\uE8F1",
        _ => "\uEA18",
    };

    private static string ProviderName(VaultKind kind) => kind switch
    {
        VaultKind.Bitwarden => "Bitwarden account",
        VaultKind.Kdbx => "KeePass database",
        _ => "Passw0rd vault file",
    };

    /// <summary>Where the vault lives: the account's server, or the file.</summary>
    internal static string ListName(VaultInfo v) => ListName(v.Name, v.Kind, v.Path);

    /// <summary>A vault's name in lists. Vault files with the same name (locked ones are named
    /// after their file) get their folder added, e.g. "Passw0rd (Work)".</summary>
    internal static string ListName(string name, VaultKind kind, string path)
    {
        if (kind == VaultKind.Bitwarden || App.Vaults.Vaults.Count(v => v.Name == name) < 2)
            return name;
        var dir = System.IO.Path.GetDirectoryName(path) ?? "";
        var folder = System.IO.Path.GetFileName(dir);
        return $"{name} ({(folder.Length > 0 ? folder : dir)})";
    }

    internal static string Describe(VaultInfo v) =>
        $"{ProviderName(v.Kind)} · {(v.Kind == VaultKind.Bitwarden ? v.Server : v.Path)}";

    /// <summary>"Offline since 3:12 PM" (with the date before today); empty while online.</summary>
    internal static string OfflineSince(VaultInfo v)
    {
        if (!v.Offline)
            return "";
        if (v.OfflineSince <= 0)
            return "Offline";
        var at = DateTimeOffset.FromUnixTimeMilliseconds(v.OfflineSince).ToLocalTime();
        var format = at.Date == DateTimeOffset.Now.Date ? "t" : "g";
        return "Offline since " + at.ToString(format, System.Globalization.CultureInfo.CurrentCulture);
    }

    /// <summary>Why it is offline: the error of the last request that failed; empty while online.</summary>
    internal static string OfflineError(VaultInfo v) =>
        v.Offline && v.OfflineError.Length > 0 ? "Last error: " + v.OfflineError : "";

    // ---- the bar itself ----

    private void AttachTitleBar()
    {
        App.Window.UseTitleBar(ShellTitleBar);
        App.Window.Activated += OnWindowActivated;
        _xamlRoot = XamlRoot;
        _xamlRoot.Changed += OnXamlRootChanged;
        ShellTitleBar.LayoutUpdated += OnTitleBarLayoutUpdated;
        UpdateVaultButton();
        UpdateBackButton();
        LayoutTitleBar();
    }

    private void DetachTitleBar()
    {
        App.Window.Activated -= OnWindowActivated;
        if (_xamlRoot is not null)
            _xamlRoot.Changed -= OnXamlRootChanged;
        ShellTitleBar.LayoutUpdated -= OnTitleBarLayoutUpdated;
        // Only while this bar is still the window's: a new shell may already have set its own regions.
        if (App.Window.ReleaseTitleBar(ShellTitleBar))
            SetPassthrough([]);
    }

    private void OnBackRequested(object sender, RoutedEventArgs e)
    {
        // Let ButtonBase finish its pointer release (Pressed -> Normal) before GoBackAsync disables it.
        DispatcherQueue.TryEnqueue(() => _ = GoBackAsync());
    }

    private void OnPaneToggleRequested(object sender, RoutedEventArgs e) => Nav.IsPaneOpen = !Nav.IsPaneOpen;

    private void UpdateBackButton()
    {
        var previous = ContentFrame.BackStack.LastOrDefault();
        BackButton.IsEnabled = previous is not null;
        var label = previous?.SourcePageType switch
        {
            var t when t == typeof(HealthPage) => "Back to Health",
            var t when t == typeof(SettingsPage) => "Back to Settings",
            _ => "Back",
        };
        ToolTipService.SetToolTip(BackButton, label + " (Alt+Left)");
        AutomationProperties.SetName(BackButton, label);
    }

    /// <summary>Like the system title bar: the title and icon fade while another window is active.</summary>
    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        var inactive = args.WindowActivationState == WindowActivationState.Deactivated;
        TitleText.Opacity = TitleIcon.Opacity = inactive ? 0.5 : 1;
    }

    private void OnTitleBarSizeChanged(object sender, SizeChangedEventArgs e) => LayoutTitleBar();

    private void OnXamlRootChanged(XamlRoot sender, XamlRootChangedEventArgs args) => LayoutTitleBar();

    /// <summary>
    /// The caption buttons' room in view pixels (AppWindow reports physical ones); search centred on
    /// the window when both sides leave room for it, otherwise centred in the gap between them.
    /// </summary>
    private void LayoutTitleBar()
    {
        if (_xamlRoot is not { } root || ShellTitleBar.ActualWidth <= 0)
            return;
        var scale = root.RasterizationScale;
        if (App.Window?.AppWindow?.TitleBar is not { } caption)
            return; // Closing.
        // Minimized, AppWindow reports a negative inset, and a negative GridLength throws (an
        // unhandled exception in a layout event, which closed the app when it was minimized).
        if (scale <= 0)
            return;
        var leftInset = Math.Max(0, caption.LeftInset / scale);
        var rightInset = Math.Max(0, caption.RightInset / scale);
        LeftInsetColumn.Width = new GridLength(leftInset);
        RightInsetColumn.Width = new GridLength(rightInset);

        var total = ShellTitleBar.ActualWidth;
        VaultName.Visibility = total >= VaultNameMinWindowWidth ? Visibility.Visible : Visibility.Collapsed;
        var left = leftInset + TitleLeft.Margin.Left + TitleLeft.ActualWidth;
        var right = rightInset + TitleRight.Margin.Right + TitleRight.ActualWidth;

        var centred = Math.Min(SearchPreferredWidth, total - 2 * (Math.Max(left, right) + TitleBarGap));
        if (centred >= SearchMinWidth)
        {
            SearchBox.Width = centred;
            SearchBox.Margin = new Thickness(0);
            SearchBox.HorizontalAlignment = HorizontalAlignment.Center;
        }
        else
        {
            var room = total - left - right - 2 * TitleBarGap;
            var width = Math.Clamp(room, 0, SearchPreferredWidth);
            SearchBox.Width = width;
            SearchBox.Margin = new Thickness(left + TitleBarGap + (room - width) / 2, 0, 0, 0);
            SearchBox.HorizontalAlignment = HorizontalAlignment.Left;
        }
    }

    /// <summary>After each layout pass: tell Windows where the clickable parts are, if they moved.</summary>
    private void OnTitleBarLayoutUpdated(object? sender, object e)
    {
        if (_xamlRoot is not { } root)
            return;
        var scale = root.RasterizationScale;
        var rects = new List<RectInt32>(5);
        foreach (var element in new FrameworkElement[] { BackButton, PaneButton, SearchBox, VaultButton, LockButton })
        {
            if (element.Visibility != Visibility.Visible || element.ActualWidth <= 0)
                continue;
            var b = element.TransformToVisual(null).TransformBounds(new Rect(0, 0, element.ActualWidth, element.ActualHeight));
            rects.Add(new RectInt32(
                (int)Math.Round(b.X * scale), (int)Math.Round(b.Y * scale),
                (int)Math.Round(b.Width * scale), (int)Math.Round(b.Height * scale)));
        }
        if (!rects.SequenceEqual(_passthrough))
            SetPassthrough([.. rects]);
    }

    /// <summary>The window's title bar is all drag area except these rectangles (physical pixels).</summary>
    private void SetPassthrough(RectInt32[] rects)
    {
        // A last layout pass can run while the window closes, after its AppWindow is gone.
        if (App.Window?.AppWindow is not { } appWindow)
            return;
        _passthrough = rects;
        InputNonClientPointerSource.GetForWindowId(appWindow.Id)
            .SetRegionRects(NonClientRegionKind.Passthrough, rects);
    }

    // ---- the vault menu ----

    private void UpdateVaultButton()
    {
        if (App.Vaults.Current is not { } v)
            return;
        VaultGlyph.Glyph = ProviderGlyph(v.Kind);
        VaultName.Text = v.Name;
        SearchBox.PlaceholderText = "Search " + v.Name;
        // The title bar's "Offline" is in the drag area, which shows no tooltips: the reason is here.
        var tip = $"{v.Name}\n{Describe(v)}";
        if (v is { Kind: VaultKind.Bitwarden, Offline: true })
        {
            tip += "\n" + OfflineSince(v);
            if (OfflineError(v) is { Length: > 0 } error)
                tip += "\n" + error;
        }
        ToolTipService.SetToolTip(VaultButton, tip);
        AutomationProperties.SetName(VaultButton, "Vault: " + v.Name);
        var status = _syncing ? "Syncing…" : v is { Kind: VaultKind.Bitwarden, Offline: true } ? "Offline" : "";
        SubtitleText.Text = status;
        SubtitleText.Visibility = status.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Built each time it opens: the vaults (with their providers), sync, and opening others.</summary>
    private void OnVaultMenuOpening(object? sender, object e)
    {
        var items = VaultMenu.Items;
        items.Clear();
        var current = App.Vaults.Current;
        foreach (var v in App.Vaults.Vaults)
        {
            var item = new RadioMenuFlyoutItem
            {
                Text = ListName(v),
                GroupName = "vaults",
                IsChecked = v.Id == current?.Id,
                Icon = new FontIcon { Glyph = ProviderGlyph(v.Kind) },
            };
            ToolTipService.SetToolTip(item, Describe(v));
            var id = v.Id;
            item.Click += async (_, _) => await SwitchVaultAsync(id);
            items.Add(item);
        }
        items.Add(new MenuFlyoutSeparator());

        if (current is { Kind: VaultKind.Bitwarden } account)
        {
            var sync = new MenuFlyoutItem
            {
                Text = "Sync now",
                Icon = new FontIcon { Glyph = "\uE895" },
                KeyboardAcceleratorTextOverride = "F5",
                IsEnabled = !_syncing,
            };
            sync.Click += async (_, _) => await SyncAsync();
            items.Add(sync);
            // Status, not a command: when the account last synced, with which server.
            items.Add(new MenuFlyoutItem { Text = SyncStatus(account) + " · " + account.Server, IsEnabled = false });
            items.Add(new MenuFlyoutSeparator());
        }

        items.Add(Command("Open a vault file…", "\uE8E5", SecureDialogs.OpenVaultAsync));
        items.Add(Command("Create a new vault…", "\uE710", SecureDialogs.CreateVaultAsync));
        items.Add(Command("Log in to Bitwarden…", "\uE753", () =>
        {
            App.Window.ShowBitwardenLogin();
            return Task.CompletedTask;
        }));
        if (App.Vaults.Vaults.Count > 1)
        {
            // Stays in the open vault, so no "leave the editor?" question.
            var reorder = new MenuFlyoutItem { Text = "Reorder vaults…", Icon = new FontIcon { Glyph = "\uE8CB" } };
            reorder.Click += async (_, _) => await VaultOrderPanel.ShowAsync();
            items.Add(reorder);
        }
    }

    /// <summary>A menu command that leaves the open vault: an editor with changes asks first.</summary>
    private MenuFlyoutItem Command(string text, string glyph, Func<Task> action)
    {
        var item = new MenuFlyoutItem { Text = text, Icon = new FontIcon { Glyph = glyph } };
        item.Click += async (_, _) =>
        {
            if (await ConfirmLeaveAsync())
                await action();
        };
        return item;
    }

    private async Task SwitchVaultAsync(string id)
    {
        if (id != Vault.Id && await ConfirmLeaveAsync())
            App.Vaults.Select(id);
    }

    private static string SyncStatus(VaultInfo v) =>
        v.Offline ? OfflineSince(v) + ", showing saved data"
        : v.LastSync > 0 ? "Synced " + Ago(v.LastSync)
        : "Not synced yet";

    private static string Ago(long ms)
    {
        var span = DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeMilliseconds(ms);
        return span.TotalMinutes < 1 ? "just now"
            : span.TotalHours < 1 ? $"{(int)span.TotalMinutes} min ago"
            : span.TotalDays < 1 ? $"{(int)span.TotalHours} h ago"
            : DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime().ToString("g", System.Globalization.CultureInfo.CurrentCulture);
    }

    private async Task SyncAsync()
    {
        if (_syncing || App.Vaults.Current is not { Kind: VaultKind.Bitwarden } v)
            return;
        _syncing = true;
        UpdateVaultButton();
        try
        {
            App.Vaults.Publish(await App.Core.SyncAsync(v.Id));
            App.Vaults.NotifyContentChanged(v.Id);
        }
        catch (CoreException ex)
        {
            await Dialogs.ErrorAsync("Couldn't sync", ex);
            try
            {
                // The failure marked the account offline, with why.
                await App.Vaults.ReloadAsync(v.Id);
            }
            catch (CoreException)
            {
                // The old state stays shown.
            }
        }
        finally
        {
            _syncing = false;
            UpdateVaultButton();
        }
    }

    /// <summary>F5: sync a Bitwarden account.</summary>
    private async void OnSyncInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (App.Vaults.Current?.Kind != VaultKind.Bitwarden)
            return;
        args.Handled = true;
        await SyncAsync();
    }

    // ---- search ----

    /// <summary>The box searches the open item list; it follows that list's query (a Health drill-in starts empty).</summary>
    private void OnContentNavigated(object sender, NavigationEventArgs e)
    {
        if (!_clearingBackStack)
            UpdateBackButton();
        if (_itemsPage is { } old)
        {
            old.ViewModel.PropertyChanged -= OnItemsPropertyChanged;
            old.SearchFocusRequested -= OnSearchFocusRequested;
        }
        _itemsPage = e.Content as ItemsPage;
        if (_itemsPage is not { } page)
        {
            SetSearchText("");
            return;
        }
        // The page makes its view model in OnNavigatedTo, which may run after this event.
        DispatcherQueue.TryEnqueue(() =>
        {
            if (!ReferenceEquals(page, _itemsPage))
                return;
            page.ViewModel.PropertyChanged += OnItemsPropertyChanged;
            page.SearchFocusRequested += OnSearchFocusRequested;
            SetSearchText(page.ViewModel.Query);
        });
    }

    private void OnItemsPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ItemsViewModel.Query) && sender is ItemsViewModel vm)
            SetSearchText(vm.Query);
    }

    private void OnSearchFocusRequested(object? sender, EventArgs e) => SearchBox.Focus(FocusState.Programmatic);

    private void SetSearchText(string text)
    {
        if (SearchBox.Text != text)
            SearchBox.Text = text;
    }

    private void OnSearchTextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        if (args.Reason != AutoSuggestionBoxTextChangeReason.UserInput)
            return;
        if (_itemsPage is { } page)
            page.ViewModel.Query = sender.Text;
        else
            ShowAllItems(); // Typing on another page: All items, searching for what was typed.
    }

    /// <summary>Enter: the first match, ready for Ctrl+U / Ctrl+P.</summary>
    private async void OnSearchSubmitted(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args)
    {
        if (_itemsPage is { } page)
            await page.SubmitSearchAsync();
        else
            ShowAllItems();
    }

    /// <summary>Esc clears the search; Down moves into the list.</summary>
    private void OnSearchKeyDown(object sender, KeyRoutedEventArgs e)
    {
        switch (e.Key)
        {
            case VirtualKey.Escape when SearchBox.Text.Length > 0:
                SetSearchText("");
                if (_itemsPage is { } page)
                    page.ViewModel.Query = "";
                e.Handled = true;
                break;
            case VirtualKey.Down when _itemsPage is { HasItems: true } list && !SearchBox.IsSuggestionListOpen:
                list.FocusList();
                e.Handled = true;
                break;
        }
    }

    /// <summary>Ctrl+F anywhere in the shell: the search box, on an item list.</summary>
    private void OnFindInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        if (_itemsPage is null)
            ShowAllItems();
        SearchBox.Focus(FocusState.Keyboard);
    }

    private void ShowAllItems()
    {
        if (AllNavItems().FirstOrDefault(i => (string)i.Tag == "all") is { } all)
            Nav.SelectedItem = all;
    }
}
