using System.Collections.ObjectModel;
using System.Numerics;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Passw0rd.App.Services;
using Windows.Foundation;
using Windows.System;
using DispatcherQueueTimer = Microsoft.UI.Dispatching.DispatcherQueueTimer;

namespace Passw0rd.App.Views;

/// <summary>A vault in the reorder list. Top level on purpose: a nested type as ItemsSource
/// crashes NativeAOT builds. Not a positional record: XAML type info can't set init-only properties.</summary>
public sealed class VaultOrderRow(string id, string name, string detail, string glyph)
{
    public string Id { get; } = id;
    public string Name { get; } = name;
    public string Detail { get; } = detail;
    public string Glyph { get; } = glyph;
}

/// <summary>Reorder vaults (the vault menu): drag a row, or Move up / Move down (Alt+Up / Alt+Down).</summary>
public sealed partial class VaultOrderPanel : UserControl
{
    private VaultOrderPanel(IEnumerable<VaultOrderRow> rows)
    {
        foreach (var row in rows)
            Rows.Add(row);
        InitializeComponent();
        // The list holds the pointer during a drag; rows may mark these handled.
        List.AddHandler(PointerMovedEvent, new PointerEventHandler(OnListPointerMoved), handledEventsToo: true);
        List.AddHandler(PointerReleasedEvent, new PointerEventHandler(OnListPointerReleased), handledEventsToo: true);
        List.AddHandler(PointerCaptureLostEvent, new PointerEventHandler(OnListPointerCaptureLost), handledEventsToo: true);
    }

    public ObservableCollection<VaultOrderRow> Rows { get; } = [];

    /// <summary>Shows the dialog; Save puts the vaults in the new order and remembers it.</summary>
    public static async Task ShowAsync()
    {
        var panel = new VaultOrderPanel(App.Vaults.Vaults.Select(v => new VaultOrderRow(v.Id, ShellPage.ListName(v), ShellPage.Describe(v), ShellPage.ProviderGlyph(v.Kind))));
        var dialog = new ContentDialog
        {
            Title = "Reorder vaults",
            Content = panel,
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        var saved = await Dialogs.ShowAsync(dialog) == ContentDialogResult.Primary;
        // Save pressed while a row was still sliding into place.
        panel.FinishSettling();
        if (saved)
            App.Vaults.Reorder(panel.Rows.Select(r => r.Id));
    }

    /// <summary>The open vault starts selected, so Move up / Move down work right away.</summary>
    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        var current = App.Vaults.Current?.Id;
        List.SelectedIndex = Rows.ToList().FindIndex(r => r.Id == current);
        UpdateButtons();
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateButtons();

    private void OnMoveUp(object sender, RoutedEventArgs e) => Move(-1, FocusState.Unfocused);

    private void OnMoveDown(object sender, RoutedEventArgs e) => Move(1, FocusState.Unfocused);

    private void OnListKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key is not (VirtualKey.Up or VirtualKey.Down) || !e.KeyStatus.IsMenuKeyDown)
            return;
        e.Handled = true;
        Move(e.Key == VirtualKey.Up ? -1 : 1, FocusState.Keyboard);
    }

    /// <summary>Move up / Move down: the row and its neighbour slide past each other.</summary>
    private void Move(int by, FocusState focus)
    {
        FinishSettling();
        var from = List.SelectedIndex;
        var to = from + by;
        if (from < 0 || to < 0 || to >= Rows.Count)
            return;
        if (!Lift(from, followPointer: false))
        {
            Commit(from, to, focus);
            return;
        }
        ShiftRows(from, to);
        Settle(from, to, focus);
    }

    // ---- dragging ----
    // Not the ListView's own drag reordering (CanReorderItems): that goes through Windows' drag and
    // drop (OLE), and it did nothing in this dialog in the installed build (2026-11-16). Plain
    // pointer events instead. A row takes the press before the ListViewItem can (it would select
    // and keep the pointer, so moving only selected), and the list holds the pointer.
    //
    // Animated with the rows' own Translation: the dragged row follows the pointer (a little
    // larger, drawn on top), the rows it passes slide over by one place, and on release it slides
    // into its place. Only then does the list really reorder, with the transforms reset in the same
    // frame. The list has no item container transitions, so that reorder doesn't animate again.

    private const double DragThreshold = 4;
    private static readonly TimeSpan SlideTime = TimeSpan.FromMilliseconds(160);

    private uint? _pointer;
    private double _pressedY;
    private bool _dragging;
    private int _from = -1;
    private int _to = -1;
    /// <summary>Distance between the tops of two rows.</summary>
    private double _pitch;
    private DispatcherQueueTimer? _settleTimer;
    private Action? _commit;

    private void OnRowPointerPressed(object sender, PointerRoutedEventArgs e)
    {
        FinishSettling();
        var point = e.GetCurrentPoint(List);
        if (_pointer is not null || !point.Properties.IsLeftButtonPressed || (sender as FrameworkElement)?.DataContext is not VaultOrderRow row)
            return;
        var index = Rows.IndexOf(row);
        if (index < 0)
            return;
        e.Handled = true;
        List.SelectedIndex = index;
        (List.ContainerFromIndex(index) as Control)?.Focus(FocusState.Pointer);
        if (!List.CapturePointer(e.Pointer))
            return;
        _pointer = e.Pointer.PointerId;
        _pressedY = point.Position.Y;
        _from = _to = index;
        _dragging = false;
    }

    private void OnListPointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (_pointer != e.Pointer.PointerId)
            return;
        e.Handled = true;
        var dy = e.GetCurrentPoint(List).Position.Y - _pressedY;
        if (!_dragging)
        {
            if (Math.Abs(dy) < DragThreshold)
                return;
            if (!Lift(_from, followPointer: true))
            {
                List.ReleasePointerCapture(e.Pointer);
                return;
            }
            _dragging = true;
        }
        // Within the list: from the first place to the last.
        dy = Math.Clamp(dy, -_from * _pitch, (Rows.Count - 1 - _from) * _pitch);
        if (Row(_from) is { } dragged)
            dragged.Translation = new Vector3(0, (float)dy, 0);
        var to = Math.Clamp(_from + (int)Math.Round(dy / _pitch), 0, Rows.Count - 1);
        if (to != _to)
        {
            _to = to;
            ShiftRows(_from, to);
        }
    }

    private void OnListPointerReleased(object sender, PointerRoutedEventArgs e)
    {
        if (_pointer != e.Pointer.PointerId)
            return;
        e.Handled = true;
        EndPointerDrag();
        List.ReleasePointerCapture(e.Pointer);
    }

    /// <summary>Only the list's own capture: rows lose theirs when the list takes it.</summary>
    private void OnListPointerCaptureLost(object sender, PointerRoutedEventArgs e)
    {
        if (_pointer == e.Pointer.PointerId && ReferenceEquals(e.OriginalSource, List))
            EndPointerDrag();
    }

    private void EndPointerDrag()
    {
        _pointer = null;
        if (_dragging)
        {
            _dragging = false;
            Settle(_from, _to, FocusState.Pointer);
        }
    }

    private UIElement? Row(int index) => List.ContainerFromIndex(index) as UIElement;

    /// <summary>Gets the rows ready to slide; false when they can't be measured or animated.</summary>
    private bool Lift(int index, bool followPointer)
    {
        if (Row(0) is not { } first || Row(1) is not { } second)
            return false;
        _pitch = second.TransformToVisual(first).TransformPoint(default).Y;
        if (_pitch <= 0)
            return false;
        try
        {
            for (var i = 0; i < Rows.Count; i++)
            {
                if (Row(i) is { } row)
                    row.TranslationTransition = i == index && followPointer ? null : new Vector3Transition { Duration = SlideTime };
            }
            if (Row(index) is FrameworkElement lifted)
            {
                Canvas.SetZIndex(lifted, 1);
                if (followPointer)
                {
                    lifted.CenterPoint = new Vector3((float)lifted.ActualWidth / 2, (float)lifted.ActualHeight / 2, 0);
                    lifted.ScaleTransition = new Vector3Transition { Duration = SlideTime };
                    lifted.Scale = new Vector3(1.02f, 1.02f, 1);
                }
            }
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            // These rows can't be animated: reorder without it.
            ResetRows();
            return false;
        }
    }

    /// <summary>The rows between the moving row's place and <paramref name="to"/> move over by one.</summary>
    private void ShiftRows(int from, int to)
    {
        for (var i = 0; i < Rows.Count; i++)
        {
            if (i == from || Row(i) is not { } row)
                continue;
            var shift = from < i && i <= to ? -_pitch : to <= i && i < from ? _pitch : 0;
            row.Translation = new Vector3(0, (float)shift, 0);
        }
    }

    /// <summary>The moving row slides into its new place; then the list takes the new order.</summary>
    private void Settle(int from, int to, FocusState focus)
    {
        if (Row(from) is { } moving)
        {
            moving.TranslationTransition = new Vector3Transition { Duration = SlideTime };
            moving.Translation = new Vector3(0, (float)((to - from) * _pitch), 0);
            moving.Scale = Vector3.One;
        }
        _commit = () => Commit(from, to, focus);
        _settleTimer ??= DispatcherQueue.CreateTimer();
        _settleTimer.Interval = SlideTime + TimeSpan.FromMilliseconds(20);
        _settleTimer.IsRepeating = false;
        _settleTimer.Tick -= OnSettled;
        _settleTimer.Tick += OnSettled;
        _settleTimer.Start();
    }

    private void OnSettled(DispatcherQueueTimer sender, object args) => FinishSettling();

    /// <summary>A row still sliding into place lands there now.</summary>
    private void FinishSettling()
    {
        _settleTimer?.Stop();
        var commit = _commit;
        _commit = null;
        commit?.Invoke();
    }

    private void Commit(int from, int to, FocusState focus)
    {
        ResetRows();
        if (from != to)
            Rows.Move(from, to);
        List.SelectedIndex = to;
        List.UpdateLayout();
        // The moved row's container can be a new one, without the focus.
        if (focus != FocusState.Unfocused)
            (List.ContainerFromIndex(to) as Control)?.Focus(focus);
        List.ScrollIntoView(Rows[to]);
        _from = _to = -1;
        UpdateButtons();
    }

    private void ResetRows()
    {
        for (var i = 0; i < Rows.Count; i++)
        {
            if (Row(i) is not { } row)
                continue;
            row.TranslationTransition = null;
            row.ScaleTransition = null;
            row.Translation = Vector3.Zero;
            row.Scale = Vector3.One;
            Canvas.SetZIndex(row, 0);
        }
    }

    private void UpdateButtons()
    {
        var i = List.SelectedIndex;
        UpButton.IsEnabled = i > 0;
        DownButton.IsEnabled = i >= 0 && i < Rows.Count - 1;
    }
}
