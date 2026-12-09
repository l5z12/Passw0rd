using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Passw0rd.App.ViewModels;
using Windows.System;

namespace Passw0rd.App.Views;

/// <summary>Bitwarden Send: the account's Sends, and opening links shared by others.</summary>
public sealed partial class SendsPage : Page
{
    public SendsPage()
    {
        InitializeComponent();
        ListSplitter.Attach("sends", defaultLength: 332, minimum: 240,
            () => Panes.ActualWidth > 0 ? Panes.ActualWidth - 32 - ItemsPage.MinDetailWidth : double.MaxValue,
            Panes, width => ListColumn.Width = new GridLength(width));
    }

    public SendsViewModel ViewModel { get; private set; } = null!;

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        ViewModel = new SendsViewModel
        {
            // Only whether something was typed: the password itself stays in the secure buffer.
            HasTypedPassword = () => PasswordBox.Length > 0,
        };
        ViewModel.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName != nameof(SendsViewModel.Editor))
                return;
            // A fresh editor starts with an empty password box.
            PasswordBox.Clear();
            if (ViewModel.Editor is not null)
                DispatcherQueue.TryEnqueue(() => NameBox.Focus(FocusState.Programmatic));
        };
        Bindings.Update();
        await ViewModel.LoadAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        PasswordBox.Clear();
        ViewModel.Dispose();
    }

    private async void OnSave(object sender, RoutedEventArgs e)
    {
        SaveButton.IsEnabled = false;
        try
        {
            // The typed password goes from the secure buffer straight to the core.
            await ViewModel.SaveAsync(PasswordBox.Length > 0 ? PasswordBox.Buffer : null);
        }
        finally
        {
            SaveButton.IsEnabled = true;
        }
    }

    // ---- keyboard ----

    /// <summary>Ctrl+N: a new text Send (File is in the New menu).</summary>
    private void OnNewInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (!ViewModel.CanCreate)
            return;
        args.Handled = true;
        ViewModel.NewCommand.Execute("Text");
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
        if (List.RowOf<SendRow>(args.OriginalSource) is { } hit)
            RowMenu(hit.Row).ShowFor(hit.Container, args);
    }

    private MenuFlyout RowMenu(SendRow row)
    {
        var vm = ViewModel;
        var menu = new MenuFlyout();
        menu.AddAction("Copy link", "\uE71B", () => vm.CopyRowLinkAsync(row));
        menu.AddSeparator();
        if (vm.CanCreate)
        {
            menu.AddAction("Edit", "\uE70F", () => vm.EditRowAsync(row), "Ctrl+E");
            if (row.HasPassword)
                menu.AddAction("Remove password", "\uE785", () => vm.RemoveRowPasswordAsync(row));
            menu.AddSeparator();
        }
        // Allowed even when a policy turned Send off.
        menu.AddAction("Delete", "\uE74D", () => vm.DeleteRowAsync(row), "Del");
        return menu;
    }
}
