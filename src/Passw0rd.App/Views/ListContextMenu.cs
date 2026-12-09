using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;

namespace Passw0rd.App.Views;

/// <summary>Right-click (or Shift+F10 / the menu key) menus on list entries.</summary>
internal static class ListContextMenu
{
    /// <summary>The list entry an element belongs to (right-click hits the text inside it).</summary>
    public static (ListViewItem Container, T Row)? RowOf<T>(this ListView list, object? source)
        where T : class
    {
        for (var e = source as DependencyObject; e is not null && !ReferenceEquals(e, list); e = VisualTreeHelper.GetParent(e))
        {
            if (e is ListViewItem container && list.ItemFromContainer(container) is T row)
                return (container, row);
        }
        return null;
    }

    /// <summary>Opens the menu at the pointer, or at the entry when the keyboard asked.</summary>
    public static void ShowFor(this MenuFlyout menu, ListViewItem container, ContextRequestedEventArgs args)
    {
        if (menu.Items.Count == 0)
            return;
        args.Handled = true;
        if (args.TryGetPosition(container, out var point))
            menu.ShowAt(container, new FlyoutShowOptions { Position = point });
        else
            menu.ShowAt(container);
    }

    public static void AddAction(this MenuFlyout menu, string text, string glyph, Func<Task> action, string? keys = null)
    {
        var item = new MenuFlyoutItem { Text = text, Icon = new FontIcon { Glyph = glyph } };
        if (keys is not null)
            item.KeyboardAcceleratorTextOverride = keys;
        item.Click += async (_, _) => await action();
        menu.Items.Add(item);
    }

    /// <summary>A separator, unless the menu is empty or already ends with one.</summary>
    public static void AddSeparator(this MenuFlyout menu)
    {
        if (menu.Items.Count > 0 && menu.Items[^1] is not MenuFlyoutSeparator)
            menu.Items.Add(new MenuFlyoutSeparator());
    }
}
